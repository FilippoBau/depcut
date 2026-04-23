package output

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/FilippoBau/depcut/internal/matcher"
)

// WriteJSON streams MatchResults from ch into w as a JSON envelope.
// The envelope has top-level keys: tool, version, run_id, timestamp, results, summary.
// Summary counters are computed as results flow through the channel.
func WriteJSON(ctx context.Context, w io.Writer, meta RunMeta, summary RunSummary, ch <-chan matcher.MatchResult) error {
	if err := writeEnvelopeOpen(w, meta); err != nil {
		return fmt.Errorf("writing envelope open: %w", err)
	}

	enc := json.NewEncoder(w)
	first := true

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case result, ok := <-ch:
			if !ok {
				return writeEnvelopeClose(w, &summary)
			}

			if !first {
				if _, err := io.WriteString(w, ","); err != nil {
					return fmt.Errorf("writing separator: %w", err)
				}
			}
			first = false

			if err := enc.Encode(result); err != nil {
				return fmt.Errorf("encoding result: %w", err)
			}

			summary.TotalAlerts++
			switch result.State {
			case matcher.Reachable:
				summary.ReachableAlerts++
			case matcher.Unreachable:
				summary.UnreachableAlerts++
			case matcher.Indeterminate:
				summary.IndeterminateAlerts++
			}
		}
	}
}

// WriteJSONSlice is a convenience wrapper that writes a slice of results
// using the streaming writer.
func WriteJSONSlice(ctx context.Context, w io.Writer, meta RunMeta, summary RunSummary, results []matcher.MatchResult) error {
	ch := make(chan matcher.MatchResult, len(results))
	for _, r := range results {
		ch <- r
	}
	close(ch)
	return WriteJSON(ctx, w, meta, summary, ch)
}

func writeEnvelopeOpen(w io.Writer, meta RunMeta) error {
	header := fmt.Sprintf(
		`{"tool":%s,"version":%s,"run_id":%s,"timestamp":%s,"results":[`,
		mustMarshal(meta.ToolName),
		mustMarshal(meta.Version),
		mustMarshal(meta.RunID),
		mustMarshal(meta.Timestamp),
	)
	_, err := io.WriteString(w, header)
	return err
}

func writeEnvelopeClose(w io.Writer, summary *RunSummary) error {
	if summary.TotalAlerts > 0 {
		summary.ReductionPercentage = float64(summary.UnreachableAlerts) / float64(summary.TotalAlerts) * 100
	}

	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		return fmt.Errorf("encoding summary: %w", err)
	}

	_, err = fmt.Fprintf(w, `],"summary":%s}`, summaryJSON)
	return err
}

// mustMarshal marshals v to JSON or panics. Used only for simple string values
// in the envelope header where failure indicates a programming error.
func mustMarshal(v string) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("json.Marshal(%q): %v", v, err))
	}
	return string(b)
}
