package output

// RunMeta holds static metadata about a tool run.
type RunMeta struct {
	ToolName  string `json:"tool"`
	Version   string `json:"version"`
	RunID     string `json:"run_id"`
	Timestamp string `json:"timestamp"` // RFC3339
}

// RunSummary holds aggregate statistics for a run. Caller pre-fills
// UniqueAdvisories, ReposAnalyzed, TotalDurationSeconds, LLMCallsMade,
// LLMCallsCached, and SymbolCacheHitRate. The JSON writer computes the
// alert counters and ReductionPercentage during streaming.
type RunSummary struct {
	TotalAlerts          int     `json:"total_alerts"`
	UniqueAdvisories     int     `json:"unique_advisories"`
	ReposAnalyzed        int     `json:"repos_analyzed"`
	ReachableAlerts      int     `json:"reachable_alerts"`
	UnreachableAlerts    int     `json:"unreachable_alerts"`
	IndeterminateAlerts  int     `json:"indeterminate_alerts"`
	ReductionPercentage  float64 `json:"reduction_percentage"`
	TotalDurationSeconds float64 `json:"total_duration_seconds"`
	LLMCallsMade         int     `json:"llm_calls_made"`
	LLMCallsCached       int     `json:"llm_calls_cached"`
	SymbolCacheHitRate   float64 `json:"symbol_cache_hit_rate"`
}
