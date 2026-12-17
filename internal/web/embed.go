package web

import "embed"

//go:embed templates/login.html templates/locales/*.json static/fwpt-auth-sdk.js
var Assets embed.FS
