package main

// Keep the executor's original status. Render only bounded receipt labels,
// and leave rows from earlier versions unchanged.
func rollbackHistoryNote(row map[string]any) string {
	if row["rollback"] == nil {
		return ""
	}
	r, _ := row["rollback"].(map[string]any)
	receiptID, _ := r["id"].(string)
	recordID, _ := row["id"].(string)
	attempt, _ := r["attempt"].(string)
	if receiptID == "" || recordID == "" || r["record_id"] != recordID || (attempt != "in_progress" && attempt != "returned" && attempt != "failed") {
		return " | rollback unknown, effect unknown"
	}
	effect := "unknown"
	if attempt == "returned" && r["effect"] == "verified" {
		effect = "verified"
	}
	return " | rollback " + attempt + ", effect " + effect
}
