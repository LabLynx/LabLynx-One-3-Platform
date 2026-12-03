// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// Starts the bundled Swagger UI on the signed-in API reference page (X-160). A file of its own, so the page needs no inline script.
window.onload = function () {
  var base = window.location.pathname.replace(/\/$/, "");
  window.ui = SwaggerUIBundle({
    url: base + "/openapi.json",
    dom_id: "#swagger-ui",
    deepLinking: true,
    docExpansion: "list",
    tagsSorter: "alpha",
    persistAuthorization: false,
    // Signed in by the browser's own session: send its cookie, and never ask the person for a key on this page.
    requestInterceptor: function (req) { req.credentials = "same-origin"; return req; }
  });
};
