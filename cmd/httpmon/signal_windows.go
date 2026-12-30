package main

// inForeground is true: a console delivers Ctrl-C to every process attached
// to it, the wrapped command included.
func inForeground() bool { return true }
