package jamf

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func TestTriggerPatchPolicy(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/oauth/token" {
			fmt.Fprint(w, `{"access_token":"tok","expires_in":1200}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	c, err := New(Config{URL: srv.URL, ClientID: "id", ClientSecret: "s", HTTP: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	ext, err := c.TriggerPatchPolicy(context.Background(), 12, 34, []string{"7", "8"})
	if err != nil || ext != "policy 12 via group 34" {
		t.Fatalf("%q %v", ext, err)
	}
	want := []string{
		"PUT /JSSResource/computergroups/id/34 <computer_group><computer_additions><computer><id>7</id></computer><computer><id>8</id></computer></computer_additions></computer_group>",
		"POST /JSSResource/computercommands/command/BlankPush/id/7,8 ",
	}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s", strings.Join(calls, "\n"))
	}
	for _, bad := range [][]string{{"7/../1"}, {"x"}, {}} {
		if _, err := c.TriggerPatchPolicy(context.Background(), 12, 34, bad); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if _, err := c.TriggerPatchPolicy(context.Background(), 0, 34, []string{"7"}); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("no policy: %v", err)
	}
}
