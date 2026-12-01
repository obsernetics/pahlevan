/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package auditlog

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const samplePayload = `{
	"apiVersion": "audit.k8s.io/v1",
	"kind": "EventList",
	"items": [
		{
			"auditID": "abc-123",
			"stage": "ResponseComplete",
			"verb": "create",
			"user": {"username": "alice", "groups": ["system:authenticated"]},
			"sourceIPs": ["10.0.0.5"],
			"objectRef": {
				"resource": "pods",
				"subresource": "exec",
				"namespace": "prod",
				"name": "web-0",
				"apiGroup": "",
				"apiVersion": "v1"
			},
			"responseStatus": {"code": 200},
			"requestReceivedTimestamp": "2026-01-02T03:04:05.123456Z",
			"stageTimestamp": "2026-01-02T03:04:05.654321Z",
			"annotations": {"authorization.k8s.io/decision": "allow"}
		},
		{
			"auditID": "def-456",
			"stage": "ResponseComplete",
			"verb": "list",
			"user": {"username": "system:serviceaccount:kube-system:controller"},
			"objectRef": {"resource": "pods", "namespace": "prod"}
		}
	]
}`

func TestParse_DecodesEveryField(t *testing.T) {
	events, err := Parse(strings.NewReader(samplePayload))
	require.NoError(t, err)
	require.Len(t, events, 2)

	e := events[0]
	assert.Equal(t, "abc-123", e.AuditID)
	assert.Equal(t, "ResponseComplete", e.Stage)
	assert.Equal(t, "create", e.Verb)
	assert.Equal(t, "alice", e.User)
	assert.Equal(t, []string{"system:authenticated"}, e.UserGroups)
	assert.Equal(t, []string{"10.0.0.5"}, e.SourceIPs)
	assert.Equal(t, "pods", e.Resource)
	assert.Equal(t, "exec", e.SubResource)
	assert.Equal(t, "prod", e.Namespace)
	assert.Equal(t, "web-0", e.Name)
	assert.Equal(t, "v1", e.APIVersion)
	assert.Equal(t, int32(200), e.ResponseStatus)
	assert.Equal(t, "allow", e.Annotations["authorization.k8s.io/decision"])
	assert.True(t, e.RequestTime.Before(e.StageTime))
	assert.Equal(t, 2026, e.RequestTime.Year())
}

func TestParse_MissingOptionalFieldsDoNotPanic(t *testing.T) {
	events, err := Parse(strings.NewReader(samplePayload))
	require.NoError(t, err)

	e := events[1]
	assert.Equal(t, "def-456", e.AuditID)
	assert.Empty(t, e.SourceIPs)
	assert.Zero(t, e.ResponseStatus)
	assert.True(t, e.RequestTime.IsZero())
	assert.True(t, e.StageTime.IsZero())
}

func TestParse_EmptyItemsReturnsEmptySlice(t *testing.T) {
	events, err := Parse(strings.NewReader(`{"apiVersion":"audit.k8s.io/v1","kind":"EventList","items":[]}`))
	require.NoError(t, err)
	assert.Empty(t, events)
}

func TestParse_NoObjectRefAtAll(t *testing.T) {
	events, err := Parse(strings.NewReader(`{"kind":"EventList","items":[{"auditID":"x","verb":"get","user":{"username":"bob"}}]}`))
	require.NoError(t, err)
	require.Len(t, events, 1)
	assert.Equal(t, "", events[0].Resource)
	assert.Equal(t, "bob", events[0].User)
}

func TestParse_InvalidJSONReturnsError(t *testing.T) {
	_, err := Parse(strings.NewReader(`{not valid json`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "decoding audit webhook payload")
}

func TestParse_WrongKindIsRejected(t *testing.T) {
	_, err := Parse(strings.NewReader(`{"kind":"Event","items":[]}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `want EventList`)
}

func TestParse_EmptyKindIsAccepted(t *testing.T) {
	// A payload missing "kind" entirely is tolerated: some test fixtures and
	// older webhook configurations omit it, and the shape is unambiguous
	// without it.
	events, err := Parse(strings.NewReader(`{"items":[{"auditID":"a","verb":"get","user":{"username":"u"}}]}`))
	require.NoError(t, err)
	require.Len(t, events, 1)
}

func TestParse_UnparsableTimestampBecomesZeroTime(t *testing.T) {
	events, err := Parse(strings.NewReader(
		`{"kind":"EventList","items":[{"auditID":"a","verb":"get","user":{"username":"u"},"requestReceivedTimestamp":"not-a-time"}]}`))
	require.NoError(t, err)
	require.Len(t, events, 1)
	assert.True(t, events[0].RequestTime.IsZero())
}

func TestParse_EmptyBodyIsAnEmptyEventList(t *testing.T) {
	events, err := Parse(strings.NewReader(`{}`))
	require.NoError(t, err)
	assert.Empty(t, events)
}

func TestEvent_Notable(t *testing.T) {
	tests := []struct {
		name string
		e    Event
		want bool
	}{
		{"pod exec", Event{Resource: "pods", SubResource: "exec"}, true},
		{"pod attach", Event{Resource: "pods", SubResource: "attach"}, true},
		{"pod exec is case sensitive and exact", Event{Resource: "pods", SubResource: "Exec"}, false},
		{"secret get", Event{Resource: "secrets", Verb: "get"}, true},
		{"secret list", Event{Resource: "secrets", Verb: "list"}, true},
		{"secret create is not notable", Event{Resource: "secrets", Verb: "create"}, false},
		{"secret delete is not notable", Event{Resource: "secrets", Verb: "delete"}, false},
		{"rolebinding create", Event{Resource: "rolebindings", Verb: "create"}, true},
		{"rolebinding update", Event{Resource: "rolebindings", Verb: "update"}, true},
		{"rolebinding patch", Event{Resource: "rolebindings", Verb: "patch"}, true},
		{"rolebinding delete is not covered", Event{Resource: "rolebindings", Verb: "delete"}, false},
		{"clusterrolebinding create", Event{Resource: "clusterrolebindings", Verb: "create"}, true},
		{"role update", Event{Resource: "roles", Verb: "update"}, true},
		{"clusterrole patch", Event{Resource: "clusterroles", Verb: "patch"}, true},
		{"plain pod get is noise", Event{Resource: "pods", Verb: "get"}, false},
		{"configmap get is noise", Event{Resource: "configmaps", Verb: "get"}, false},
		{"zero value event", Event{}, false},
		{"pod list without subresource", Event{Resource: "pods", Verb: "list"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.e.Notable())
		})
	}
}

func TestHandler_RejectsNonPost(t *testing.T) {
	h := Handler{}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	assert.Equal(t, http.MethodPost, rec.Header().Get("Allow"))
}

func TestHandler_InvalidBodyReturns400(t *testing.T) {
	h := Handler{}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("not json"))
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestHandler_NilSinkStillAnswers200(t *testing.T) {
	h := Handler{}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(samplePayload))
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestHandler_SinkReceivesEveryEventByDefault(t *testing.T) {
	var got []Event
	h := Handler{Sink: func(e Event) { got = append(got, e) }}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(samplePayload))
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Len(t, got, 2)
}

func TestHandler_NotableOnlyFiltersTheSink(t *testing.T) {
	var got []Event
	h := Handler{Sink: func(e Event) { got = append(got, e) }, NotableOnly: true}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(samplePayload))
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	// Only the pod exec in the fixture is notable; the plain "list" is not.
	require.Len(t, got, 1)
	assert.Equal(t, "abc-123", got[0].AuditID)
}

func TestHandler_BodyOverLimitIsRejected(t *testing.T) {
	big := `{"kind":"EventList","items":[` + strings.Repeat(`{"auditID":"a","verb":"get","user":{"username":"u"}},`, 10000) + `{"auditID":"last","verb":"get","user":{"username":"u"}}]}`
	h := Handler{MaxBodyBytes: 64}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(big))
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestHandler_DefaultMaxBodyBytesAcceptsAnOrdinaryPayload(t *testing.T) {
	h := Handler{Sink: func(Event) {}}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(samplePayload))
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
}

func BenchmarkParse(b *testing.B) {
	var buf bytes.Buffer
	buf.WriteString(`{"kind":"EventList","items":[`)
	for i := 0; i < 100; i++ {
		if i > 0 {
			buf.WriteByte(',')
		}
		fmt.Fprintf(&buf, `{"auditID":"id-%d","stage":"ResponseComplete","verb":"get","user":{"username":"u"},"objectRef":{"resource":"pods","namespace":"ns"}}`, i)
	}
	buf.WriteString(`]}`)
	payload := buf.Bytes()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Parse(bytes.NewReader(payload)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEvent_Notable(b *testing.B) {
	e := Event{Resource: "rolebindings", Verb: "update"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = e.Notable()
	}
}

func BenchmarkHandler_ServeHTTP(b *testing.B) {
	h := Handler{Sink: func(Event) {}, NotableOnly: true}
	body := []byte(samplePayload)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	}
}

func TestAuditTimeLayoutMatchesRequestReceivedTimestamp(t *testing.T) {
	// Guards the exact layout constant against drift: the API server writes
	// RFC3339 with nanosecond precision, and a layout that silently degrades
	// to second precision would still "parse" but lose ordering between
	// events received within the same second.
	got := parseAuditTime("2026-06-15T10:20:30.999999999Z")
	want := time.Date(2026, 6, 15, 10, 20, 30, 999999999, time.UTC)
	assert.True(t, got.Equal(want), "got %v, want %v", got, want)
}
