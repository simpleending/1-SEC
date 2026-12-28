// Package reportstyle provides the self-contained styles and original brand
// artwork shared by the saved CLI reports and the standalone benchmark reader.
package reportstyle

import _ "embed"

// Markup defines named html/template fragments and loads no external resources.
//
//go:embed report_style.html
var Markup string
