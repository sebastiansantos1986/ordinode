package intune

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func TestAddPCsToPatchGroup(t *testing.T) {
	const md1, md2 = "aaaaaaaa-0000-0000-0000-000000000001", "aaaaaaaa-0000-0000-0000-000000000002"
	const aad1, obj1 = "bbbbbbbb-0000-0000-0000-000000000001", "cccccccc-0000-0000-0000-000000000001"
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			fmt.Fprint(w, `{"access_token":"tok","expires_in":3600}`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		calls = append(calls, r.Method+" "+r.URL.Path+" "+r.URL.Query().Get("$filter")+string(b))
		switch r.URL.Path {
		case "/v1.0/deviceManagement/managedDevices/" + md1:
			fmt.Fprintf(w, `{"azureADDeviceId":%q}`, aad1)
		case "/v1.0/deviceManagement/managedDevices/" + md2: // not Entra-joined
			fmt.Fprint(w, `{"azureADDeviceId":"00000000-0000-0000-0000-000000000000"}`)
		case "/v1.0/devices":
			fmt.Fprintf(w, `{"value":[{"id":%q}]}`, obj1)
		case "/v1.0/groups/" + groupID + "/members/$ref":
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c, err := New(Config{TenantID: "t", ClientID: "c", ClientSecret: testSecret, GraphURL: srv.URL + "/v1.0", GraphBetaURL: srv.URL + "/beta", LoginURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	c.http.Sleep = func(ctx context.Context, d time.Duration) error { return ctx.Err() }
	ext, failed, err := c.AddPCsToPatchGroup(context.Background(), groupID, []string{md1, md2})
	if err != nil || len(failed) != 1 || failed[0] != md2 || !strings.Contains(ext, "1 PCs added") {
		t.Fatalf("%q %v %v", ext, failed, err)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "deviceId eq '"+aad1+"'") || !strings.Contains(joined, `POST /v1.0/groups/`+groupID+`/members/$ref {"@odata.id":"`+srv.URL+`/v1.0/directoryObjects/`+obj1+`"}`) {
		t.Fatalf("calls:\n%s", joined)
	}
	if _, _, err := c.AddPCsToPatchGroup(context.Background(), "not-a-guid", []string{md1}); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
	if _, _, err := c.AddPCsToPatchGroup(context.Background(), groupID, []string{"x'or'1"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
}
