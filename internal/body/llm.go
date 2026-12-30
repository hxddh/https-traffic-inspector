package body

import (
	"fmt"
	"strings"
)

// ToolCall is one tool or function call a model made.
type ToolCall struct {
	Name string `json:"name"`
	ID   string `json:"id,omitempty"`
	// Arguments is the JSON text the model produced, joined from its
	// fragments when it was streamed.
	Arguments string `json:"arguments,omitempty"`
}

// LLMInfo is what a complete (not streamed) model response says, in the same
// terms StreamInfo uses for a streamed one.
type LLMInfo struct {
	Model      string           `json:"model,omitempty"`
	Assembled  string           `json:"assembled,omitempty"`
	Reasoning  string           `json:"reasoning,omitempty"`
	ToolCalls  []string         `json:"tool_calls,omitempty"`
	ToolInputs []ToolCall       `json:"tool_inputs,omitempty"`
	StopReason string           `json:"stop_reason,omitempty"`
	Usage      map[string]int64 `json:"usage,omitempty"`
}

// maxToolCalls bounds how many calls of one response are kept.
const maxToolCalls = 64

// llmCollector gathers a model's output from the events of a stream or from
// one complete response. It reads the OpenAI Chat Completions and Responses,
// Anthropic Messages, Google Gemini and Ollama formats.
type llmCollector struct {
	model, stop     string
	text, reasoning strings.Builder
	names           []string // distinct tool names, in order
	calls           []*toolBuf
	byKey           map[string]*toolBuf
	usage           map[string]int64
}

type toolBuf struct {
	name, id string
	args     strings.Builder
}

func (c *llmCollector) setModel(m string) {
	if c.model == "" {
		c.model = m
	}
}

func (c *llmCollector) setStop(s string) {
	if s != "" {
		c.stop = s
	}
}

func (c *llmCollector) setUsage(k string, n int64) {
	if n <= 0 {
		return
	}
	if c.usage == nil {
		c.usage = map[string]int64{}
	}
	c.usage[k] = n
}

// call returns the call known by key, creating it when a name arrives; key
// "" is always a new call.
func (c *llmCollector) call(key, name, id string) *toolBuf {
	t := c.byKey[key]
	if key == "" {
		t = nil
	}
	if t == nil {
		if name == "" || len(c.calls) >= maxToolCalls {
			return nil
		}
		t = &toolBuf{}
		c.calls = append(c.calls, t)
		if key != "" {
			if c.byKey == nil {
				c.byKey = map[string]*toolBuf{}
			}
			c.byKey[key] = t
		}
	}
	if name != "" && t.name == "" {
		t.name = name
		known := false
		for _, n := range c.names {
			known = known || n == name
		}
		if !known {
			c.names = append(c.names, name)
		}
	}
	if id != "" {
		t.id = id
	}
	return t
}

func (t *toolBuf) add(fragment string) {
	if t != nil {
		t.args.WriteString(fragment)
	}
}

// set replaces what was gathered with the complete arguments.
func (t *toolBuf) set(v any) {
	if t == nil || v == nil {
		return
	}
	s, ok := v.(string)
	if !ok {
		b, err := marshalNoEscape(v)
		if err != nil {
			return
		}
		s = strings.TrimSpace(string(b))
	}
	if s != "" {
		t.args.Reset()
		t.args.WriteString(s)
	}
}

func objVal(o Object, k string) any {
	v, _ := o.Get(k)
	return v
}

func eachObj(arr []any, fn func(int, Object)) {
	for i, v := range arr {
		if o, ok := v.(Object); ok {
			fn(i, o)
		}
	}
}

func key(kind string, v any) string { return kind + fmt.Sprint(v) }

// feed reads one stream event, or one complete response.
func (c *llmCollector) feed(obj Object) {
	c.setModel(objStr(obj, "model"))
	c.setModel(objStr(obj, "modelVersion"))
	c.anthropic(obj)
	c.openAIChat(obj)
	c.openAIResponses(obj)
	c.gemini(obj)
	c.ollama(obj)
	if u, ok := objObj(obj, "usage"); ok {
		c.readUsage(u)
	}
	if u, ok := objObj(obj, "usageMetadata"); ok {
		c.readUsage(u)
	}
}

func (c *llmCollector) anthropic(obj Object) {
	block := func(k string, b Object) {
		switch objStr(b, "type") {
		case "text":
			c.text.WriteString(objStr(b, "text"))
		case "thinking":
			c.reasoning.WriteString(objStr(b, "thinking"))
		case "tool_use", "server_tool_use":
			t := c.call(k, objStr(b, "name"), objStr(b, "id"))
			// A streamed block starts with empty input; the fragments follow.
			if in, ok := objObj(b, "input"); ok && len(in) > 0 {
				t.set(in)
			}
		}
	}
	if msg, ok := objObj(obj, "message"); ok { // message_start
		c.setModel(objStr(msg, "model"))
		if u, ok := objObj(msg, "usage"); ok {
			c.readUsage(u)
		}
	}
	if cb, ok := objObj(obj, "content_block"); ok {
		block(key("block", objVal(obj, "index")), cb)
	}
	if d, ok := objObj(obj, "delta"); ok {
		c.text.WriteString(objStr(d, "text"))
		c.reasoning.WriteString(objStr(d, "thinking"))
		if s := objStr(d, "partial_json"); s != "" {
			c.call(key("block", objVal(obj, "index")), "", "").add(s)
		}
		c.setStop(objStr(d, "stop_reason"))
	}
	if objStr(obj, "type") == "message" {
		if content, ok := objArr(obj, "content"); ok {
			eachObj(content, func(_ int, b Object) { block("", b) })
		}
		c.setStop(objStr(obj, "stop_reason"))
	}
}

func (c *llmCollector) openAIChat(obj Object) {
	choices, ok := objArr(obj, "choices")
	if !ok || len(choices) == 0 {
		return
	}
	c0, ok := choices[0].(Object)
	if !ok {
		return
	}
	c.setStop(objStr(c0, "finish_reason"))
	c.text.WriteString(objStr(c0, "text")) // legacy completions
	for _, k := range []string{"delta", "message"} {
		d, ok := objObj(c0, k)
		if !ok {
			continue
		}
		c.text.WriteString(objStr(d, "content"))
		if r := objStr(d, "reasoning_content"); r != "" {
			c.reasoning.WriteString(r)
		} else {
			c.reasoning.WriteString(objStr(d, "reasoning"))
		}
		tcs, _ := objArr(d, "tool_calls")
		eachObj(tcs, func(i int, tc Object) {
			fn, ok := objObj(tc, "function")
			if !ok {
				return
			}
			k2 := "" // a complete message lists each call once
			if k == "delta" {
				idx := objVal(tc, "index")
				if idx == nil {
					idx = i
				}
				k2 = key("chat", idx)
			}
			c.call(k2, objStr(fn, "name"), objStr(tc, "id")).add(objStr(fn, "arguments"))
		})
	}
}

func (c *llmCollector) openAIResponses(obj Object) {
	item := func(it Object, complete bool) {
		switch objStr(it, "type") {
		case "function_call":
			id := objStr(it, "id")
			k := ""
			if id != "" {
				k = key("item", id)
			}
			callID := objStr(it, "call_id")
			if callID == "" {
				callID = id
			}
			c.call(k, objStr(it, "name"), callID).set(objVal(it, "arguments"))
		case "message":
			if content, ok := objArr(it, "content"); ok && complete {
				eachObj(content, func(_ int, p Object) {
					if objStr(p, "type") == "output_text" {
						c.text.WriteString(objStr(p, "text"))
					}
				})
			}
		case "reasoning":
			if sum, ok := objArr(it, "summary"); ok && complete {
				eachObj(sum, func(_ int, p Object) { c.reasoning.WriteString(objStr(p, "text")) })
			}
		}
	}
	switch objStr(obj, "type") {
	case "response.output_text.delta":
		c.text.WriteString(objStr(obj, "delta"))
	case "response.reasoning_summary_text.delta", "response.reasoning_text.delta":
		c.reasoning.WriteString(objStr(obj, "delta"))
	case "response.function_call_arguments.delta":
		c.call(key("item", objStr(obj, "item_id")), "", "").add(objStr(obj, "delta"))
	}
	if it, ok := objObj(obj, "item"); ok {
		item(it, false)
	}
	finish := func(r Object) {
		c.setModel(objStr(r, "model"))
		if u, ok := objObj(r, "usage"); ok {
			c.readUsage(u)
		}
		switch s := objStr(r, "status"); s {
		case "completed", "failed", "incomplete":
			if d, ok := objObj(r, "incomplete_details"); ok && objStr(d, "reason") != "" {
				s = objStr(d, "reason")
			}
			c.setStop(s)
		}
	}
	if r, ok := objObj(obj, "response"); ok {
		finish(r)
	}
	if objStr(obj, "object") == "response" {
		finish(obj)
		if out, ok := objArr(obj, "output"); ok {
			eachObj(out, func(_ int, it Object) { item(it, true) })
		}
	}
}

func (c *llmCollector) gemini(obj Object) {
	cands, ok := objArr(obj, "candidates")
	if !ok || len(cands) == 0 {
		return
	}
	c0, ok := cands[0].(Object)
	if !ok {
		return
	}
	c.setStop(objStr(c0, "finishReason"))
	content, _ := objObj(c0, "content")
	parts, _ := objArr(content, "parts")
	eachObj(parts, func(_ int, p Object) {
		if thought, _ := objVal(p, "thought").(bool); thought {
			c.reasoning.WriteString(objStr(p, "text"))
		} else {
			c.text.WriteString(objStr(p, "text"))
		}
		if fc, ok := objObj(p, "functionCall"); ok {
			c.call("", objStr(fc, "name"), objStr(fc, "id")).set(objVal(fc, "args"))
		}
	})
}

// ollama reads /api/chat and /api/generate, whose every message has "done".
func (c *llmCollector) ollama(obj Object) {
	if _, ok := objVal(obj, "done").(bool); !ok || objStr(obj, "model") == "" {
		return
	}
	c.text.WriteString(objStr(obj, "response"))
	c.setStop(objStr(obj, "done_reason"))
	if m, ok := objObj(obj, "message"); ok {
		c.text.WriteString(objStr(m, "content"))
		c.reasoning.WriteString(objStr(m, "thinking"))
		tcs, _ := objArr(m, "tool_calls")
		eachObj(tcs, func(_ int, tc Object) {
			if fn, ok := objObj(tc, "function"); ok {
				c.call("", objStr(fn, "name"), "").set(objVal(fn, "arguments"))
			}
		})
	}
	c.readUsage(obj)
}

// usageKeys maps each provider's counters to one set of names. A dot
// descends into an object.
var usageKeys = [][2]string{
	{"input_tokens", "input_tokens"},
	{"prompt_tokens", "input_tokens"},
	{"promptTokenCount", "input_tokens"},
	{"prompt_eval_count", "input_tokens"},
	{"output_tokens", "output_tokens"},
	{"completion_tokens", "output_tokens"},
	{"candidatesTokenCount", "output_tokens"},
	{"eval_count", "output_tokens"},
	{"total_tokens", "total_tokens"},
	{"totalTokenCount", "total_tokens"},
	{"cache_read_input_tokens", "cache_read_tokens"},
	{"prompt_tokens_details.cached_tokens", "cache_read_tokens"},
	{"input_tokens_details.cached_tokens", "cache_read_tokens"},
	{"prompt_cache_hit_tokens", "cache_read_tokens"},
	{"cachedContentTokenCount", "cache_read_tokens"},
	{"cache_creation_input_tokens", "cache_write_tokens"},
	{"completion_tokens_details.reasoning_tokens", "reasoning_tokens"},
	{"output_tokens_details.reasoning_tokens", "reasoning_tokens"},
	{"thoughtsTokenCount", "reasoning_tokens"},
}

func (c *llmCollector) readUsage(u Object) {
	for _, p := range usageKeys {
		o, k := u, p[0]
		if outer, inner, ok := strings.Cut(k, "."); ok {
			if o, ok = objObj(u, outer); !ok {
				continue
			}
			k = inner
		}
		if n, ok := jsonInt(objVal(o, k)); ok {
			c.setUsage(p[1], n)
		}
	}
}

// inputs lists the calls, their arguments sharing budget.
func (c *llmCollector) inputs(budget int) []ToolCall {
	var out []ToolCall
	for _, t := range c.calls {
		out = append(out, ToolCall{Name: t.name, ID: t.id, Arguments: t.args.String()})
	}
	return clipInputs(out, budget)
}

func clipInputs(in []ToolCall, budget int) []ToolCall {
	if len(in) == 0 {
		return nil
	}
	per := max(budget/len(in), 160)
	out := append([]ToolCall(nil), in...)
	for i := range out {
		out[i].Arguments = clipNoted(out[i].Arguments, per)
	}
	return out
}

// clipNoted shortens s to budget bytes and says how much was left out.
func clipNoted(s string, budget int) string {
	if budget <= 0 || len(s) <= budget {
		return s
	}
	cut := clipUTF8(s, budget)
	return cut + fmt.Sprintf("…(+%d bytes)", len(s)-len(cut))
}

// ExtractLLM describes v when it is a complete model response, or returns
// nil. Only the shapes the providers document count, so an unrelated API
// that happens to have a "model" field is left alone.
func ExtractLLM(v any, budget int) *LLMInfo {
	obj, ok := v.(Object)
	if !ok || !isLLMResponse(obj) {
		return nil
	}
	var c llmCollector
	c.feed(obj)
	return &LLMInfo{
		Model: c.model, Assembled: clipNoted(c.text.String(), budget), Reasoning: clipNoted(c.reasoning.String(), budget),
		ToolCalls: c.names, ToolInputs: c.inputs(budget), StopReason: c.stop, Usage: c.usage,
	}
}

func isLLMResponse(o Object) bool {
	model := objStr(o, "model") != ""
	if choices, ok := objArr(o, "choices"); ok && len(choices) > 0 && model {
		c0, _ := choices[0].(Object)
		_, msg := objObj(c0, "message")
		return msg || strings.HasSuffix(objStr(o, "object"), "completion")
	}
	if _, ok := objArr(o, "content"); ok && model && objStr(o, "type") == "message" && objStr(o, "role") == "assistant" {
		return true
	}
	if _, ok := objArr(o, "output"); ok && model && objStr(o, "object") == "response" {
		return true
	}
	if _, ok := objArr(o, "candidates"); ok {
		_, um := objObj(o, "usageMetadata")
		return um || objStr(o, "modelVersion") != ""
	}
	if _, ok := objObj(o, "usage"); ok && model && objStr(o, "object") == "list" {
		return true // embeddings
	}
	if _, ok := objVal(o, "done").(bool); ok && model {
		_, msg := objObj(o, "message")
		_, resp := o.Get("response")
		return msg || resp
	}
	return false
}

// RPCMethod is the JSON-RPC 2.0 method of a request body: "tools/list",
// or, for the calls of the Model Context Protocol that name what they act on,
// "tools/call search". A batch lists its first methods. "" when v is not a
// JSON-RPC request.
func RPCMethod(v any) string {
	one := func(v any) string {
		o, ok := v.(Object)
		if !ok || objStr(o, "jsonrpc") != "2.0" {
			return ""
		}
		m := objStr(o, "method")
		if p, ok := objObj(o, "params"); ok {
			switch m {
			case "tools/call", "prompts/get":
				if n := objStr(p, "name"); n != "" {
					m += " " + n
				}
			}
		}
		return m
	}
	arr, ok := v.([]any)
	if !ok {
		return clipRPC(one(v))
	}
	var names []string
	more := 0
	for _, x := range arr {
		switch m := one(x); {
		case m == "":
		case len(names) < 3:
			names = append(names, m)
		default:
			more++
		}
	}
	s := strings.Join(names, ", ")
	if more > 0 {
		s += fmt.Sprintf(" (+%d)", more)
	}
	return clipRPC(s)
}

func clipRPC(s string) string {
	if r := []rune(s); len(r) > 80 {
		return string(r[:80]) + "…"
	}
	return s
}

// writeLLM appends the parts common to a streamed and a complete response.
func writeLLM(b *strings.Builder, model, stop string, usage map[string]int64) {
	if model != "" {
		fmt.Fprintf(b, ", model=%s", model)
	}
	if stop != "" {
		fmt.Fprintf(b, ", stop=%s", stop)
	}
	in, out := usage["input_tokens"], usage["output_tokens"]
	switch tot := usage["total_tokens"]; {
	case in > 0 || out > 0:
		fmt.Fprintf(b, ", tokens=%d→%d", in, out)
	case tot > 0:
		fmt.Fprintf(b, ", tokens=%d", tot)
	}
	for _, k := range [][2]string{{"cache_read_tokens", "cache read"}, {"cache_write_tokens", "cache write"}, {"reasoning_tokens", "reasoning"}} {
		if n := usage[k[0]]; n > 0 {
			fmt.Fprintf(b, ", %s=%d", k[1], n)
		}
	}
}

func writeToolCalls(b *strings.Builder, names []string, inputs []ToolCall) {
	if len(inputs) == 0 {
		if len(names) > 0 {
			fmt.Fprintf(b, "\nTool calls: %s", strings.Join(names, ", "))
		}
		return
	}
	b.WriteString("\nTool calls: ")
	for i, t := range inputs {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(b, "%s(%s)", t.Name, t.Arguments)
	}
}

// FormatLLMText summarises a complete model response. Its text is in the body
// shown below it, so it is not repeated.
func FormatLLMText(l *LLMInfo) string {
	var b strings.Builder
	writeLLM(&b, l.Model, l.StopReason, l.Usage)
	s := "[LLM: " + strings.TrimPrefix(b.String(), ", ") + "]"
	b.Reset()
	writeToolCalls(&b, l.ToolCalls, l.ToolInputs)
	return s + b.String()
}
