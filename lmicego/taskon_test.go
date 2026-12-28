package main

import "testing"

func TestTaskXMLOnReadsTheTasksOwnEnabled(t *testing.T) {
	on := `<?xml version="1.0" encoding="UTF-16"?><Task><Triggers><TimeTrigger><Enabled>false</Enabled></TimeTrigger></Triggers><Settings><Hidden>false</Hidden></Settings></Task>`
	off := `<Task><Settings><Enabled>false</Enabled></Settings></Task>`
	if !taskXMLOn(on) {
		t.Error("a task with a trigger off is off")
	}
	if taskXMLOn(off) {
		t.Error("a task whose settings say off is on")
	}
	if !taskXMLOn("<\x00T\x00a\x00s\x00k\x00>\x00") {
		t.Error("a definition in UTF-16 with no Settings is not read as on")
	}
}
