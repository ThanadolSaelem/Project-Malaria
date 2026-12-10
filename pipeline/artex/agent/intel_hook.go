package agent

// TaskIntelProvider is an optional server-installed hook that returns a compact,
// anti-FP-verified CVE/CWE/OWASP/MITRE threat intelligence briefing for a task.
// Nil in standalone/unit-test runs (no-op).
var TaskIntelProvider func(taskID int64) string

func taskIntelBlock(taskID int64) string {
	if TaskIntelProvider == nil || taskID <= 0 {
		return ""
	}
	return TaskIntelProvider(taskID)
}
