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

// Package auditlog parses the Kubernetes API server's audit webhook payload
// and normalizes each entry into an Event a caller can filter, report or
// correlate with what the node agents already observe.
//
// Pahlevan's eBPF data plane sees what happens inside a container: which
// files it opened, which binaries it ran, which destinations it dialed. It
// sees nothing of what happens at the API server - a `kubectl exec`, a role
// binding granted, a secret read through the API - because none of that
// touches a kernel hook the agent watches. The Kubernetes audit log is the
// only record of those actions, and this package is the first step toward
// closing that gap: a parser, a normalizer and a notability filter. It is not
// yet a correlation engine against node events, and nothing in this tree runs
// it as a webhook backend yet - see ROADMAP.md, "Kubernetes audit-log
// ingestion".
package auditlog

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Event is one normalized audit record: enough to report, export or
// correlate, with the webhook envelope and the API server's own verbosity
// stripped away.
type Event struct {
	AuditID        string
	Stage          string
	Verb           string
	APIGroup       string
	APIVersion     string
	Resource       string
	SubResource    string
	Namespace      string
	Name           string
	User           string
	UserGroups     []string
	SourceIPs      []string
	ResponseStatus int32
	RequestTime    time.Time
	StageTime      time.Time
	Annotations    map[string]string
}

// Notable reports whether the event is one of the ones that motivate this
// package: an exec or attach into a container, a secret read, or a change to
// a role or role binding. Everything else - the constant stream of get, list
// and watch calls every controller and kubectl command makes - is noise an
// operator does not want repeated through Slack or PagerDuty.
//
// This is deliberately a fixed, small rule set rather than a configurable
// policy language: a filter an operator must first learn to write is a
// filter most will leave at "everything," which is the exact failure mode
// pkg/export's denials-only default exists to avoid.
func (e Event) Notable() bool {
	switch {
	case e.Resource == "pods" && (e.SubResource == "exec" || e.SubResource == "attach"):
		return true
	case e.Resource == "secrets" && (e.Verb == "get" || e.Verb == "list"):
		return true
	case isRoleResource(e.Resource) && isWriteVerb(e.Verb):
		return true
	default:
		return false
	}
}

func isRoleResource(resource string) bool {
	switch resource {
	case "roles", "clusterroles", "rolebindings", "clusterrolebindings":
		return true
	default:
		return false
	}
}

func isWriteVerb(verb string) bool {
	switch verb {
	case "create", "update", "patch":
		return true
	default:
		return false
	}
}

// webhookEnvelope mirrors the subset of audit.k8s.io/v1 EventList the API
// server posts to an audit webhook backend. Hand-rolled rather than imported
// from k8s.io/apiserver: that module pulls in the apiserver's own dependency
// tree for a handful of JSON fields this package reads once and discards.
type webhookEnvelope struct {
	APIVersion string        `json:"apiVersion"`
	Kind       string        `json:"kind"`
	Items      []webhookItem `json:"items"`
}

type webhookItem struct {
	AuditID                  string            `json:"auditID"`
	Stage                    string            `json:"stage"`
	Verb                     string            `json:"verb"`
	User                     webhookUserInfo   `json:"user"`
	SourceIPs                []string          `json:"sourceIPs,omitempty"`
	ObjectRef                *webhookObjectRef `json:"objectRef,omitempty"`
	ResponseStatus           *webhookStatus    `json:"responseStatus,omitempty"`
	RequestReceivedTimestamp string            `json:"requestReceivedTimestamp,omitempty"`
	StageTimestamp           string            `json:"stageTimestamp,omitempty"`
	Annotations              map[string]string `json:"annotations,omitempty"`
}

type webhookUserInfo struct {
	Username string   `json:"username"`
	Groups   []string `json:"groups,omitempty"`
}

type webhookObjectRef struct {
	Resource    string `json:"resource,omitempty"`
	SubResource string `json:"subresource,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	Name        string `json:"name,omitempty"`
	APIGroup    string `json:"apiGroup,omitempty"`
	APIVersion  string `json:"apiVersion,omitempty"`
}

type webhookStatus struct {
	Code int32 `json:"code,omitempty"`
}

// auditTimeLayout is the RFC3339 variant the API server writes audit
// timestamps in.
const auditTimeLayout = time.RFC3339Nano

// Parse decodes one audit webhook POST body into normalized events.
//
// It rejects a payload whose kind is set and is not EventList rather than
// silently returning zero events: an API server posting some other shape is
// a configuration error the caller needs to see, not a quiet no-op.
func Parse(body io.Reader) ([]Event, error) {
	var env webhookEnvelope
	if err := json.NewDecoder(body).Decode(&env); err != nil {
		return nil, fmt.Errorf("decoding audit webhook payload: %w", err)
	}
	if env.Kind != "" && env.Kind != "EventList" {
		return nil, fmt.Errorf("audit webhook payload has kind %q, want EventList", env.Kind)
	}
	events := make([]Event, 0, len(env.Items))
	for _, item := range env.Items {
		events = append(events, normalize(item))
	}
	return events, nil
}

func normalize(item webhookItem) Event {
	e := Event{
		AuditID:     item.AuditID,
		Stage:       item.Stage,
		Verb:        item.Verb,
		User:        item.User.Username,
		UserGroups:  item.User.Groups,
		SourceIPs:   item.SourceIPs,
		Annotations: item.Annotations,
		RequestTime: parseAuditTime(item.RequestReceivedTimestamp),
		StageTime:   parseAuditTime(item.StageTimestamp),
	}
	if item.ObjectRef != nil {
		e.Resource = item.ObjectRef.Resource
		e.SubResource = item.ObjectRef.SubResource
		e.Namespace = item.ObjectRef.Namespace
		e.Name = item.ObjectRef.Name
		e.APIGroup = item.ObjectRef.APIGroup
		e.APIVersion = item.ObjectRef.APIVersion
	}
	if item.ResponseStatus != nil {
		e.ResponseStatus = item.ResponseStatus.Code
	}
	return e
}

// parseAuditTime returns the zero time for an empty or unparsable timestamp
// rather than failing the whole event: a record worth acting on should not
// be dropped over a field a caller may not even read.
func parseAuditTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(auditTimeLayout, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// DefaultMaxBodyBytes bounds a single webhook POST body. The API server can
// batch many audit events into one delivery; this is generous enough for a
// large batch while still refusing an unbounded body from a misconfigured or
// hostile sender.
const DefaultMaxBodyBytes = 10 << 20 // 10 MiB

// Handler turns Sink into an http.Handler suitable for registering as a
// Kubernetes audit webhook backend.
//
// Sink receives every event the handler decides to report; it must not
// block, for the same reason every other Pahlevan event handler must not
// block: a webhook backend that stalls the API server's audit delivery does
// not just lose events, it can make write requests to the cluster slower.
type Handler struct {
	// Sink is called once per reported event. A nil Sink makes the handler a
	// no-op that still answers 200, which is useful for a liveness check
	// against the endpoint before anything is wired to consume it.
	Sink func(Event)
	// NotableOnly filters with Event.Notable before Sink sees anything, the
	// same "denials only by default" posture pkg/export takes: a channel
	// that repeats every get and list is a channel that gets muted.
	NotableOnly bool
	// MaxBodyBytes overrides DefaultMaxBodyBytes. Zero or negative uses the
	// default.
	MaxBodyBytes int64
}

// ServeHTTP implements http.Handler.
func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	limit := h.MaxBodyBytes
	if limit <= 0 {
		limit = DefaultMaxBodyBytes
	}
	body := http.MaxBytesReader(w, r.Body, limit)

	events, err := Parse(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if h.Sink != nil {
		for _, e := range events {
			if h.NotableOnly && !e.Notable() {
				continue
			}
			h.Sink(e)
		}
	}

	w.WriteHeader(http.StatusOK)
}
