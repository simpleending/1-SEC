package core

import "time"

// APIRoute describes one route that answered. It holds names, never values.
type APIRoute struct {
	Method       string    `json:"method"`
	Path         string    `json:"path"`
	Group        string    `json:"group"` // declared, not declared, declared, never used, or not compared
	Calls        int64     `json:"calls"`
	Errors       int64     `json:"errors"`  // answers with 500 or more
	SignIn       string    `json:"sign_in"` // always, mixed, none or unknown
	Parameters   []string  `json:"parameters,omitempty"`
	Fields       []string  `json:"fields,omitempty"`
	PersonalData []string  `json:"personal_data,omitempty"`
	FirstSeen    time.Time `json:"first_seen,omitzero"`
	LastSeen     time.Time `json:"last_seen,omitzero"`
}

// APIRouteList is what the engine learned from requests. Without traffic for a
// route it knows nothing about it.
type APIRouteList struct {
	Routes   []APIRoute `json:"routes"`
	Since    time.Time  `json:"since,omitzero"`
	Full     bool       `json:"full"`     // some routes are missing
	Compared bool       `json:"compared"` // with an OpenAPI file
}

// APIRouteReporter is a module that keeps the list.
type APIRouteReporter interface {
	APIRoutes() APIRouteList
}
