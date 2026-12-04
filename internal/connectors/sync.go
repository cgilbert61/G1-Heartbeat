package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// PageResult is returned by a vendor page parser when walking paginated inventory APIs.
type PageResult struct {
	Agents  []DiscoveredAgent
	NextURL string
}

// FetchPagedInventory enumerates a vendor's published inventory API across pages while
// respecting HTTP 429 Too Many Requests + Retry-After backoff and reporting live progress.
func FetchPagedInventory(
	ctx context.Context,
	client *http.Client,
	firstURL string,
	authHeader string,
	parsePage func(resp *http.Response, body []byte) (PageResult, error),
	onProgress func(pages, seen int),
) ([]DiscoveredAgent, error) {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	var all []DiscoveredAgent
	nextURL := firstURL
	pages := 0
	const maxPages = 500

	for nextURL != "" && pages < maxPages {
		var resp *http.Response
		var err error

		// Retry up to 3 times on HTTP 429 respecting Retry-After
		for attempt := 0; attempt < 4; attempt++ {
			req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, nextURL, nil)
			if rErr != nil {
				return nil, rErr
			}
			if authHeader != "" {
				req.Header.Set("Authorization", authHeader)
			}
			req.Header.Set("Accept", "application/json")

			resp, err = client.Do(req)
			if err != nil {
				return nil, err
			}
			if resp.StatusCode != http.StatusTooManyRequests {
				break
			}
			retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"))
			_ = resp.Body.Close()
			if attempt == 3 {
				return nil, fmt.Errorf("inventory sync rate-limited (HTTP 429) after retries")
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(retryAfter):
			}
		}

		if resp.StatusCode != http.StatusOK {
			code := resp.StatusCode
			_ = resp.Body.Close()
			return nil, fmt.Errorf("inventory API returned HTTP %d", code)
		}

		var raw json.RawMessage
		decErr := json.NewDecoder(resp.Body).Decode(&raw)
		if decErr != nil {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("decode inventory page: %w", decErr)
		}
		pr, pErr := parsePage(resp, raw)
		_ = resp.Body.Close()
		if pErr != nil {
			return nil, pErr
		}

		pages++
		all = append(all, pr.Agents...)
		if onProgress != nil {
			onProgress(pages, len(all))
		}
		nextURL = strings.TrimSpace(pr.NextURL)
	}
	return all, nil
}

func parseRetryAfter(header string) time.Duration {
	header = strings.TrimSpace(header)
	if header == "" {
		return 100 * time.Millisecond
	}
	if secs, err := strconv.Atoi(header); err == nil && secs >= 0 {
		if secs == 0 {
			return 20 * time.Millisecond
		}
		// Cap single test/runtime wait to 5s for responsiveness
		if secs > 5 {
			secs = 5
		}
		return time.Duration(secs) * time.Second
	}
	if ms, err := time.ParseDuration(header); err == nil && ms > 0 {
		return ms
	}
	return 100 * time.Millisecond
}

// ParseLinkNext extracts the URL for rel="next" from an RFC 5988 Link header (used by Okta, etc.).
func ParseLinkNext(linkHeader string) string {
	for _, part := range strings.Split(linkHeader, ",") {
		part = strings.TrimSpace(part)
		if strings.Contains(part, `rel="next"`) {
			start := strings.Index(part, "<")
			end := strings.Index(part, ">")
			if start >= 0 && end > start+1 {
				return part[start+1 : end]
			}
		}
	}
	return ""
}
