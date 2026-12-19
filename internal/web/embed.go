package web

import "embed"

//go:embed templates/login.html templates/oauth_bind.html templates/oauth_result.html templates/locales/*.json static/*.js
var Assets embed.FS
