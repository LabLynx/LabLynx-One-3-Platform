// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 LabLynx, Inc.
// Starts the bundled Swagger UI on the public copy of the API reference. "Try it out" is off (no method may be submitted):
// the copy belongs to no server, and the page makes no request but the one for openapi.json beside it.
window.onload = function () {
  window.ui = SwaggerUIBundle({
    url: "openapi.json",
    dom_id: "#swagger-ui",
    deepLinking: true,
    docExpansion: "list",
    tagsSorter: "alpha",
    persistAuthorization: false,
    supportedSubmitMethods: []
  });
};
