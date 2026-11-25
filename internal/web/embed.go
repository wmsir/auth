package web

import "embed"

//go:embed templates/login.html static/fwpt-auth-sdk.js
var Assets embed.FS
