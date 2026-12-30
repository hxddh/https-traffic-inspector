package body

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// StreamEvent is one event from an SSE or NDJSON stream.
type StreamEvent struct {
	Event string `json:"event,omitempty"`
	ID    string `json:"id,omitempty"`
	Data  any    `json:"data,omitempty"`
}

// StreamInfo summarises a Server-Sent Events (text/event-stream) or NDJSON
// stream, preserving both the beginning and the end (where errors, finish
// reasons and token usage appear) and assembling common LLM token deltas.
type StreamInfo struct {
	Format    string  `json:"format"` // "sse" or "ndjson"
	Events    int     `json:"events"`
	TTFTMs    float64 `json:"ttft_ms,omitempty"`
	Model     string  `json:"model,omitempty"`
	Assembled string  `json:"assembled,omitempty"`
	// Reasoning is the model's thinking, where the API returns it.
	Reasoning string   `json:"reasoning,omitempty"`
	ToolCalls []string `json:"tool_calls,omitempty"` // distinct names
	// ToolInputs lists every call with its arguments.
	ToolInputs []ToolCall `json:"tool_inputs,omitempty"`
	// TokensPerSec is the output rate, from the first event to the last.
	TokensPerSec float64          `json:"tokens_per_sec,omitempty"`
	StopReason   string           `json:"stop_reason,omitempty"`
	Usage        map[string]int64 `json:"usage,omitempty"`
	Error        string           `json:"error,omitempty"`
	Head         []StreamEvent    `json:"head,omitempty"`
	Tail         []StreamEvent    `json:"tail,omitempty"`
	Omitted      int              `json:"omitted,omitempty"`
}

// IsSSE reports whether ct is Server-Sent Events.
func IsSSE(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	media, _, _ := strings.Cut(ct, ";")
	return strings.TrimSpace(media) == "text/event-stream"
}

// IsNDJSON reports whether ct is newline-delimited JSON.
func IsNDJSON(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	media, _, _ := strings.Cut(ct, ";")
	switch strings.TrimSpace(media) {
	case "application/x-ndjson", "application/ndjson", "application/jsonl", "application/jsonlines", "application/json-seq":
		return true
	}
	return false
}

// DecodeSSE parses a text/event-stream body into a structured StreamInfo.
func DecodeSSE(data []byte, budget int) *StreamInfo {
	norm := strings.ReplaceAll(string(data), "\r\n", "\n")
	blocks := strings.Split(norm, "\n\n")
	var rawEvents []StreamEvent
	for _, blk := range blocks {
		blk = strings.Trim(blk, "\n")
		if blk == "" {
			continue
		}
		var evName, evID string
		var dataLines []string
		hasField := false
		for _, line := range strings.Split(blk, "\n") {
			if line == "" || strings.HasPrefix(line, ":") {
				continue
			}
			field, val, hasColon := strings.Cut(line, ":")
			if hasColon && strings.HasPrefix(val, " ") {
				val = val[1:]
			}
			switch field {
			case "event":
				evName = val
				hasField = true
			case "id":
				evID = val
				hasField = true
			case "data":
				dataLines = append(dataLines, val)
				hasField = true
			}
		}
		if !hasField {
			continue
		}
		payload := strings.Join(dataLines, "\n")
		if strings.TrimSpace(payload) == "[DONE]" && evName == "" {
			continue
		}
		ev := StreamEvent{Event: evName, ID: evID}
		if v, err := ParseJSON([]byte(payload)); err == nil {
			ev.Data = v
		} else if payload != "" {
			ev.Data = payload
		}
		rawEvents = append(rawEvents, ev)
	}
	return buildStreamInfo("sse", rawEvents, budget)
}

// DecodeNDJSON parses a newline-delimited JSON stream into a StreamInfo.
func DecodeNDJSON(data []byte, budget int) *StreamInfo {
	lines := bytes.Split(data, []byte{'\n'})
	var rawEvents []StreamEvent
	for _, l := range lines {
		l = bytes.TrimSpace(bytes.TrimLeft(l, "\x1e")) // RFC 7464 RS prefix
		if len(l) == 0 {
			continue
		}
		v, err := ParseJSON(l)
		if err != nil {
			// A stream that is not valid JSON per line is not NDJSON.
			if len(rawEvents) == 0 {
				return nil
			}
			rawEvents = append(rawEvents, StreamEvent{Data: string(l)})
			continue
		}
		rawEvents = append(rawEvents, StreamEvent{Data: v})
	}
	if len(rawEvents) == 0 {
		return nil
	}
	return buildStreamInfo("ndjson", rawEvents, budget)
}

func buildStreamInfo(format string, events []StreamEvent, budget int) *StreamInfo {
	info := &StreamInfo{Format: format, Events: len(events)}
	if len(events) == 0 {
		return info
	}
	var llm llmCollector

	var errEvents []StreamEvent
	for _, ev := range events {
		isErr := strings.EqualFold(ev.Event, "error")
		if obj, ok := ev.Data.(Object); ok {
			llm.feed(obj)
			if typ := objStr(obj, "type"); typ == "error" {
				isErr = true
			}
			if eVal, hasErr := obj.Get("error"); hasErr && eVal != nil && eVal != false {
				isErr = true
			}
			if isErr && info.Error == "" {
				if h := ErrorHint(obj); h != "" {
					info.Error = h
				} else if r := objStr(obj, "reason"); r != "" {
					info.Error = clip(r)
				} else if b, err := json.Marshal(obj); err == nil && len(b) > 0 && string(b) != "{}" {
					info.Error = clip(string(b))
				}
			}
		} else if isErr && info.Error == "" {
			if s, ok := ev.Data.(string); ok && s != "" {
				info.Error = clip(s)
			} else if ev.Data != nil {
				if b, err := json.Marshal(ev.Data); err == nil && len(b) > 0 {
					info.Error = clip(string(b))
				}
			}
		}
		if isErr {
			if info.Error == "" {
				if ev.Event != "" {
					info.Error = clip(ev.Event)
				} else {
					info.Error = "stream error"
				}
			}
			errEvents = append(errEvents, ev)
		}
	}

	info.Model, info.StopReason, info.Usage = llm.model, llm.stop, llm.usage
	info.Assembled = clipNoted(llm.text.String(), budget)
	info.Reasoning = clipNoted(llm.reasoning.String(), budget)
	info.ToolCalls, info.ToolInputs = llm.names, llm.inputs(budget)

	// Head + Tail + Error-frame windowing: never drop the tail or error frames.
	perBudget := eventBudget(budget)
	shrinkEv := func(e StreamEvent) StreamEvent { return shrinkEvent(e, perBudget) }

	const headMax, tailMax = 2, 2
	if len(events) <= headMax+tailMax+1 {
		for _, e := range events {
			info.Head = append(info.Head, shrinkEv(e))
		}
		return info
	}
	for _, e := range events[:headMax] {
		info.Head = append(info.Head, shrinkEv(e))
	}
	tailStart := len(events) - tailMax
	for _, e := range errEvents {
		// Ensure mid-stream error events appear in Tail if they happened before tailStart.
		inTail := false
		for _, te := range events[tailStart:] {
			if te.Event == e.Event && fmt.Sprint(te.Data) == fmt.Sprint(e.Data) {
				inTail = true
				break
			}
		}
		if !inTail && len(info.Tail) < 2 {
			info.Tail = append(info.Tail, shrinkEv(e))
		}
	}
	for _, e := range events[tailStart:] {
		info.Tail = append(info.Tail, shrinkEv(e))
	}
	info.Omitted = len(events) - headMax - tailMax
	return info
}

func objStr(o Object, k string) string {
	v, ok := o.Get(k)
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

func objObj(o Object, k string) (Object, bool) {
	v, ok := o.Get(k)
	if !ok {
		return nil, false
	}
	sub, ok := v.(Object)
	return sub, ok
}

func objArr(o Object, k string) ([]any, bool) {
	v, ok := o.Get(k)
	if !ok {
		return nil, false
	}
	arr, ok := v.([]any)
	return arr, ok
}

func jsonInt(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case float64:
		return int64(n), true
	case int64:
		return n, true
	}
	return 0, false
}

func clipUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// FormatStreamText renders a StreamInfo concisely for text output and TUI.
func FormatStreamText(s *StreamInfo) string {
	if s == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[%s: %d events", strings.ToUpper(s.Format), s.Events)
	if s.TTFTMs > 0 {
		fmt.Fprintf(&b, ", ttft %.0fms", s.TTFTMs)
	}
	writeLLM(&b, s.Model, s.StopReason, s.Usage)
	if s.TokensPerSec > 0 {
		fmt.Fprintf(&b, ", %.1f tokens/s", s.TokensPerSec)
	}
	b.WriteByte(']')
	if s.Error != "" {
		fmt.Fprintf(&b, "\nERROR: %s", s.Error)
	}
	writeToolCalls(&b, s.ToolCalls, s.ToolInputs)
	if s.Reasoning != "" {
		fmt.Fprintf(&b, "\nReasoning:\n  %s", strings.ReplaceAll(s.Reasoning, "\n", "\n  "))
	}
	if s.Assembled != "" {
		fmt.Fprintf(&b, "\nAssembled:\n  %s", strings.ReplaceAll(s.Assembled, "\n", "\n  "))
	}
	writeEv := func(e StreamEvent) {
		label := e.Event
		if label == "" {
			label = "data"
		}
		d, _ := marshalNoEscape(e.Data)
		fmt.Fprintf(&b, "\n  %s: %s", label, string(d))
	}
	if len(s.Head) > 0 && s.Assembled == "" {
		for _, e := range s.Head {
			writeEv(e)
		}
		if s.Omitted > 0 {
			fmt.Fprintf(&b, "\n  … (%d events omitted)", s.Omitted)
		}
		for _, e := range s.Tail {
			writeEv(e)
		}
	} else if len(s.Tail) > 0 && s.Error != "" {
		for _, e := range s.Tail {
			writeEv(e)
		}
	}
	return b.String()
}

// eventBudget is how many bytes each head/tail event's data may take of a
// stream rendering's budget.
func eventBudget(budget int) int { return max(budget/6, 160) }

// shrinkEvent fits one event's data within perBudget bytes.
func shrinkEvent(e StreamEvent, perBudget int) StreamEvent {
	out := StreamEvent{Event: e.Event, ID: e.ID}
	switch d := e.Data.(type) {
	case string:
		if len(d) > perBudget {
			out.Data = clipUTF8(d, perBudget) + "…"
		} else {
			out.Data = d
		}
	case nil:
	default:
		v, _ := TruncateJSON(d, perBudget)
		out.Data = v
	}
	return out
}

// Budgeted returns a copy of a stream summary fitted to a display budget:
// the assembled text and each head/tail event are shortened as a fresh
// rendering with that budget would shorten them. Counts, usage, the error
// and which events are kept are unchanged. It is used to show a summary
// saved at capture time, which may have been made with a larger budget.
func (s *StreamInfo) Budgeted(budget int) *StreamInfo {
	if s == nil {
		return nil
	}
	c := *s
	c.Assembled, c.Reasoning = clipNoted(c.Assembled, budget), clipNoted(c.Reasoning, budget)
	c.ToolInputs = clipInputs(c.ToolInputs, budget)
	per := eventBudget(budget)
	shrink := func(evs []StreamEvent) []StreamEvent {
		if evs == nil {
			return nil
		}
		out := make([]StreamEvent, len(evs))
		for i, e := range evs {
			e.Data = orderedJSON(e.Data)
			out[i] = shrinkEvent(e, per)
		}
		return out
	}
	c.Head, c.Tail = shrink(s.Head), shrink(s.Tail)
	return &c
}

// orderedJSON converts event data read back from a record, where JSON
// objects decode as map[string]any, into the Object form TruncateJSON can
// shorten. Strings, nil and data already in that form are returned as is.
func orderedJSON(v any) any {
	switch v.(type) {
	case nil, string, Object:
		return v
	}
	b, err := marshalNoEscape(v)
	if err != nil {
		return v
	}
	if p, err := ParseJSON(b); err == nil {
		return p
	}
	return v
}
