package server

import (
	"path/filepath"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

func mkMsgRec(role llm.Role, blocks ...llm.ContentBlock) transcript.Record {
	m := llm.Message{Role: role, Content: blocks}
	return transcript.Record{
		UUID:      newTranscriptUUID(),
		SessionID: "conv-1",
		Type:      "message",
		Message:   &m,
	}
}

func TestExtractCanonicalTurns_WithCompactionAndRepeatedPrompt(t *testing.T) {
	u0 := mkMsgRec(llm.RoleUser, llm.ContentBlock{Type: llm.BlockText, Text: "What is core switch?"})
	a0 := mkMsgRec(llm.RoleAssistant, llm.ContentBlock{Type: llm.BlockText, Text: "Core switch is..."})

	// Repeated identical prompt (e.g., first attempt stopped, user resent same text)
	u1 := mkMsgRec(llm.RoleUser, llm.ContentBlock{Type: llm.BlockText, Text: "What is ACL?"})
	u2 := mkMsgRec(llm.RoleUser, llm.ContentBlock{Type: llm.BlockText, Text: "What is ACL?"})
	a2 := mkMsgRec(llm.RoleAssistant, llm.ContentBlock{Type: llm.BlockText, Text: "ACL stands for..."})

	// Turn 3 starts, calls a tool, then compaction runs mid-turn and replays u1..tr1, then calls another tool + answers!
	u3 := mkMsgRec(llm.RoleUser, llm.ContentBlock{Type: llm.BlockText, Text: "Explain diagram"})
	tu1 := mkMsgRec(llm.RoleAssistant, llm.ContentBlock{Type: llm.BlockToolUse, ID: "t1", Name: "Read"})
	tr1 := mkMsgRec(llm.RoleUser, llm.ToolResultText("t1", "ok", false))

	boundary := transcript.Record{UUID: newTranscriptUUID(), SessionID: "conv-1", Type: "boundary"}
	cb := mkMsgRec(llm.RoleUser, llm.ContentBlock{Type: llm.BlockCompactBoundary})
	summary := mkMsgRec(llm.RoleUser, llm.ContentBlock{Type: llm.BlockText, Text: "This session is being continued from a previous conversation that ran out of context."})

	// Replayed copies immediately after boundary
	tu2 := mkMsgRec(llm.RoleAssistant, llm.ContentBlock{Type: llm.BlockToolUse, ID: "t2", Name: "Bash"})
	tr2 := mkMsgRec(llm.RoleUser, llm.ToolResultText("t2", "done", false))
	a3 := mkMsgRec(llm.RoleAssistant, llm.ContentBlock{Type: llm.BlockText, Text: "Here is the explanation."})

	recs := []transcript.Record{
		u0, a0,
		u1,
		u2, a2,
		u3, tu1, tr1,
		boundary, cb, summary,
		u2, a2, u3, tu1, tr1, // replayed tail after boundary
		tu2, tr2, a3,         // new messages continuing turn 3
	}

	turns := extractCanonicalTurns(recs)
	if len(turns) != 4 {
		t.Fatalf("expected 4 canonical turns, got %d", len(turns))
	}
	if len(turns[0]) != 2 || len(turns[1]) != 1 || len(turns[2]) != 2 || len(turns[3]) != 6 {
		t.Fatalf("unexpected turn lengths: %d, %d, %d, %d", len(turns[0]), len(turns[1]), len(turns[2]), len(turns[3]))
	}
	if got := turns[3][5].Message.Content[0].Text; got != "Here is the explanation." {
		t.Fatalf("expected final turn-3 reply preserved, got %q", got)
	}
}

func TestWriteTranscriptAtomically_RelinksParentUUIDAndDeletesEmpty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "conv-99.jsonl")

	r1 := mkMsgRec(llm.RoleUser, llm.ContentBlock{Type: llm.BlockText, Text: "hi"})
	r2 := mkMsgRec(llm.RoleAssistant, llm.ContentBlock{Type: llm.BlockText, Text: "hello"})

	if err := writeTranscriptAtomically(path, "conv-99", []transcript.Record{r1, r2}); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	store := transcript.NewStore(dir)
	loaded, err := store.Load(path)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if len(loaded) != 2 {
		t.Fatalf("expected 2 records, got %d", len(loaded))
	}
	if loaded[0].SessionID != "conv-99" || loaded[1].SessionID != "conv-99" {
		t.Fatalf("session_id mismatch: %q, %q", loaded[0].SessionID, loaded[1].SessionID)
	}
	if loaded[0].ParentUUID != "" || loaded[1].ParentUUID != loaded[0].UUID {
		t.Fatalf("parent_uuid chain broken: %q -> %q", loaded[0].UUID, loaded[1].ParentUUID)
	}

	// Writing empty slice removes the file cleanly.
	if err := writeTranscriptAtomically(path, "conv-99", nil); err != nil {
		t.Fatalf("empty write failed: %v", err)
	}
	loaded, err = store.Load(path)
	if err != nil || len(loaded) != 0 {
		t.Fatalf("expected empty after removal, got len=%d err=%v", len(loaded), err)
	}
}
