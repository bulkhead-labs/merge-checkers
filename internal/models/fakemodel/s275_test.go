package fakemodel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func postModel(t *testing.T, url, body string) (*http.Response, []byte) {
	t.Helper()
	resp, data := postJSON(t, url, "", "", body)
	return resp, data
}

func openAIWithSystem(system, user string) string {
	raw, _ := json.Marshal(map[string]any{
		"model":      "m1",
		"max_tokens": 16,
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
	})
	return string(raw)
}

func anthropicWithSystem(system, user string) string {
	raw, _ := json.Marshal(map[string]any{
		"model":      "claude-fake",
		"max_tokens": 16,
		"system":     system,
		"messages": []map[string]string{
			{"role": "user", "content": user},
		},
	})
	return string(raw)
}

func responseText(t *testing.T, provider string, data []byte) string {
	t.Helper()
	if provider == "anthropic" {
		var out struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		}
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("decode anthropic response %s: %v", data, err)
		}
		var b strings.Builder
		for _, block := range out.Content {
			if block.Type == "text" {
				b.WriteString(block.Text)
			}
		}
		return b.String()
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(data, &out); err != nil || len(out.Choices) != 1 {
		t.Fatalf("decode openai response %s: %v", data, err)
	}
	return out.Choices[0].Message.Content
}

func TestS_275_2_MatchIsOrderIndependent(t *testing.T) {
	const matchText = "if (user.lastLoginAt) return createSession(user);"
	script := `{"v":1,
	  "default":{"kind":"ok","verdict":"pass","findings":[]},
	  "match":[
	    {"contains":"` + matchText + `","response":{"kind":"ok","verdict":"deny","findings":[{"path":"src/auth/login.ts","line":8,"message":"caught"}]}},
	    {"contains":"` + matchText + `","response":{"kind":"ok","verdict":"grey","findings":[]}}
	  ],
	  "queue":[
	    {"kind":"ok","verdict":"grey","findings":[]},
	    {"kind":"ok","verdict":"deny","findings":[]}
	  ],
	  "exhausted":"error"}`

	t.Run("match beats queue and works on both providers", func(t *testing.T) {
		_, ts := startServer(t, script)
		openaiURL := ts.URL + "/v1/chat/completions"
		anthropicURL := ts.URL + "/v1/messages"

		// 1. Non-matching request takes queue[0] (grey).
		resp, data := postModel(t, openaiURL, openAIWithSystem("system prompt", "ordinary diff"))
		if resp.StatusCode != 200 || !strings.Contains(responseText(t, "openai", data), `"verdict":"grey"`) {
			t.Fatalf("queue[0] response = %d %s", resp.StatusCode, data)
		}
		// 2. Match in the system message on Anthropic answers deny with the
		// first match entry's finding and does not advance the queue.
		resp, data = postModel(t, anthropicURL, anthropicWithSystem("context: "+matchText, "ordinary diff"))
		if resp.StatusCode != 200 {
			t.Fatalf("anthropic match status = %d %s", resp.StatusCode, data)
		}
		text := responseText(t, "anthropic", data)
		if !strings.Contains(text, `"verdict":"deny"`) || !strings.Contains(text, `"message":"caught"`) || strings.Contains(text, `"verdict":"grey"`) {
			t.Errorf("anthropic match answer = %s, want first entry's deny finding", text)
		}
		// 3. Non-matching request still takes queue[1] (deny without finding).
		resp, data = postModel(t, anthropicURL, anthropicWithSystem("system prompt", "another diff"))
		if resp.StatusCode != 200 {
			t.Fatalf("queue[1] status = %d %s", resp.StatusCode, data)
		}
		text = responseText(t, "anthropic", data)
		if !strings.Contains(text, `"verdict":"deny"`) || strings.Contains(text, `"message":"caught"`) {
			t.Errorf("queue[1] answer = %s, want deny without the matched finding", text)
		}
		// 4. Queue is now exhausted for non-matching requests.
		resp, data = postModel(t, openaiURL, openAIWithSystem("system prompt", "third diff"))
		if resp.StatusCode != 500 || !strings.Contains(string(data), "script_exhausted") {
			t.Errorf("exhausted non-match = %d %s, want 500 script_exhausted", resp.StatusCode, data)
		}
		// 5. A match still answers after the queue is exhausted.
		resp, data = postModel(t, openaiURL, openAIWithSystem("system prompt", "new line: "+matchText))
		if resp.StatusCode != 200 {
			t.Fatalf("matched after exhaustion status = %d %s", resp.StatusCode, data)
		}
		text = responseText(t, "openai", data)
		if !strings.Contains(text, `"verdict":"deny"`) || !strings.Contains(text, `"message":"caught"`) {
			t.Errorf("matched after exhaustion = %s, want deny finding", text)
		}
	})

	t.Run("shuffled and concurrent requests get only the matching answer", func(t *testing.T) {
		srv, ts := startServer(t, `{"v":1,
		  "default":{"kind":"ok","verdict":"pass","findings":[]},
		  "match":[{"contains":"ONLY_THIS","response":{"kind":"ok","verdict":"deny","findings":[{"path":"src/a.ts","line":3,"message":"m"}]}}]}`)
		const n = 24
		var wg sync.WaitGroup
		errCh := make(chan string, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				provider := "openai"
				url := ts.URL + "/v1/chat/completions"
				if i%2 == 1 {
					provider = "anthropic"
					url = ts.URL + "/v1/messages"
				}
				matches := i%3 == 0
				needle := "plain request"
				if matches {
					needle = "diff has ONLY_THIS inside"
				}
				body := openAIWithSystem("sys", needle)
				if provider == "anthropic" {
					body = anthropicWithSystem("sys", needle)
				}
				req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader([]byte(body)))
				if err != nil {
					errCh <- err.Error()
					return
				}
				req.Header.Set("Content-Type", "application/json")
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					errCh <- err.Error()
					return
				}
				data, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != 200 {
					errCh <- fmt.Sprintf("status %d: %s", resp.StatusCode, data)
					return
				}
				var text string
				if provider == "anthropic" {
					var out struct {
						Content []struct {
							Type string `json:"type"`
							Text string `json:"text"`
						} `json:"content"`
					}
					if json.Unmarshal(data, &out) == nil {
						for _, block := range out.Content {
							if block.Type == "text" {
								text += block.Text
							}
						}
					}
				} else {
					var out struct {
						Choices []struct {
							Message struct {
								Content string `json:"content"`
							} `json:"message"`
						} `json:"choices"`
					}
					if json.Unmarshal(data, &out) == nil && len(out.Choices) == 1 {
						text = out.Choices[0].Message.Content
					}
				}
				if matches {
					if !strings.Contains(text, `"verdict":"deny"`) || !strings.Contains(text, `"message":"m"`) {
						errCh <- "matching request got " + text
					}
				} else if !strings.Contains(text, `"verdict":"pass"`) || strings.Contains(text, `"message":"m"`) {
					errCh <- "non-matching request got " + text
				}
			}(i)
		}
		wg.Wait()
		close(errCh)
		for msg := range errCh {
			t.Error(msg)
		}
		if srv.RequestCount() != n {
			t.Errorf("request count = %d, want %d", srv.RequestCount(), n)
		}
	})

	t.Run("bad match scripts are refused", func(t *testing.T) {
		many := make([]string, 101)
		for i := range many {
			many[i] = `{"contains":"x","response":{"verdict":"pass"}}`
		}
		text4097 := strings.Repeat("a", 4097)
		bad := []struct {
			name string
			raw  string
		}{
			{"empty contains", `{"v":1,"default":{"verdict":"pass"},"match":[{"contains":"","response":{"verdict":"deny"}}]}`},
			{"NUL contains", `{"v":1,"default":{"verdict":"pass"},"match":[{"contains":"a\u0000b","response":{"verdict":"deny"}}]}`},
			{"contains too long", `{"v":1,"default":{"verdict":"pass"},"match":[{"contains":"` + text4097 + `","response":{"verdict":"deny"}}]}`},
			{"too many entries", `{"v":1,"default":{"verdict":"pass"},"match":[` + strings.Join(many, ",") + `]}`},
			{"invalid response", `{"v":1,"default":{"verdict":"pass"},"match":[{"contains":"x","response":{}}]}`},
			{"unknown match field", `{"v":1,"default":{"verdict":"pass"},"match":[{"contains":"x","response":{"verdict":"deny"},"extra":1}]}`},
			{"unknown response field", `{"v":1,"default":{"verdict":"pass"},"match":[{"contains":"x","response":{"verdict":"deny","bogus":true}}]}`},
			{"missing response", `{"v":1,"default":{"verdict":"pass"},"match":[{"contains":"x"}]}`},
		}
		for _, tc := range bad {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := ParseScript([]byte(tc.raw)); err == nil {
					t.Errorf("ParseScript(%s) succeeded, want error", tc.name)
				}
			})
		}
		// Invalid UTF-8 in contains is refused by the strict decoder.
		raw := []byte(`{"v":1,"default":{"verdict":"pass"},"match":[{"contains":"a` + "\xff" + `b","response":{"verdict":"deny"}}]}`)
		if _, err := ParseScript(raw); err == nil {
			t.Error("ParseScript accepted invalid UTF-8 in contains")
		}
		// Boundaries accepted: 100 entries and a 4096-byte contains.
		ok := []string{}
		for i := 0; i < 100; i++ {
			ok = append(ok, `{"contains":"x","response":{"verdict":"pass"}}`)
		}
		if _, err := ParseScript([]byte(`{"v":1,"default":{"verdict":"pass"},"match":[` + strings.Join(ok, ",") + `]}`)); err != nil {
			t.Errorf("ParseScript refused 100 match entries: %v", err)
		}
		text4096 := strings.Repeat("a", 4096)
		if _, err := ParseScript([]byte(`{"v":1,"default":{"verdict":"pass"},"match":[{"contains":"` + text4096 + `","response":{"verdict":"deny"}}]}`)); err != nil {
			t.Errorf("ParseScript refused 4096-byte contains: %v", err)
		}
	})

	t.Run("old scripts without match are unchanged", func(t *testing.T) {
		srv, ts := startServer(t, `{"v":1,"default":{"kind":"ok","verdict":"deny","findings":[]}}`)
		if len(srv.script.Match) != 0 {
			t.Errorf("Match = %+v, want empty for an old script", srv.script.Match)
		}
		resp, data := postModel(t, ts.URL+"/v1/chat/completions", openAIWithSystem("s", "u"))
		if resp.StatusCode != 200 || !strings.Contains(responseText(t, "openai", data), `"verdict":"deny"`) {
			t.Fatalf("old script response = %d %s", resp.StatusCode, data)
		}
		// Queue semantics without match are unchanged.
		_, ts2 := startServer(t, `{"v":1,"default":{"verdict":"pass"},"queue":[{"verdict":"deny"},{"verdict":"grey"}]}`)
		for i, want := range []string{"deny", "grey"} {
			resp, data := postModel(t, ts2.URL+"/v1/chat/completions", openAIWithSystem("s", "u"))
			if resp.StatusCode != 200 || !strings.Contains(responseText(t, "openai", data), `"verdict":"`+want+`"`) {
				t.Errorf("queue[%d] = %d %s, want %s", i, resp.StatusCode, data, want)
			}
		}
	})
}
