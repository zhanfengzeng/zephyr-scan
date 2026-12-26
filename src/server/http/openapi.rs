//! The hand-written OpenAPI document.

use super::*;

/// OpenAPI 3.0 description of the scan API.
pub(crate) async fn openapi() -> impl IntoResponse {
    (StatusCode::OK, Json(openapi_spec())).into_response()
}

/// The OpenAPI 3.0 specification document.
pub(crate) fn openapi_spec() -> serde_json::Value {
    json!({
        "openapi": "3.0.3",
        "info": {
            "title": "ZephyrScan Scan API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Content security scanning engine (HTTP + async tasks)."
        },
        "paths": {
            "/health": { "get": { "summary": "Liveness probe", "responses": { "200": { "description": "OK" } } } },
            "/ready": { "get": { "summary": "Readiness probe (draining / rules gate)", "responses": { "200": { "description": "Ready" }, "503": { "description": "Not ready" } } } },
            "/metrics": { "get": { "summary": "Prometheus metrics", "responses": { "200": { "description": "Text exposition" } } } },
            "/api/v1/capabilities": { "get": { "summary": "Engine capability declaration (formats, stages, limits, egress posture), derived from the live configuration", "responses": { "200": { "description": "JSON declaration" } } } },
            "/api/v1/status": { "get": { "summary": "Engine status", "responses": { "200": { "description": "OK" } } } },
            "/api/v1/scan": {
                "post": {
                    "summary": "Scan a raw payload (inline result)",
                    "requestBody": { "content": { "*/*": {} } },
                    "responses": {
                        "200": { "description": "Scan report", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ScanReport" } } } },
                        "400": { "description": "Body stream read error" },
                        "413": { "description": "Payload exceeds max_body_bytes" }
                    }
                }
            },
            "/api/v1/scan/async": {
                "post": {
                    "summary": "Submit a payload for asynchronous scanning",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/AsyncScanRequest" } } }
                    },
                    "responses": {
                        "202": { "description": "Task accepted", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/TaskAccepted" } } } },
                        "400": { "description": "Missing body_b64" }
                    }
                }
            },
            "/api/v1/scan/async/{id}": {
                "get": {
                    "summary": "Query async task status and result",
                    "parameters": [ { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } } ],
                    "responses": {
                        "200": { "description": "Task status", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Task" } } } },
                        "404": { "description": "Unknown task" }
                    }
                }
            },
            "/api/v1/scan/batch": {
                "post": {
                    "summary": "Scan a batch of payloads",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/BatchScanRequest" } } }
                    },
                    "responses": {
                        "200": { "description": "Per-item results" },
                        "400": { "description": "Empty batch" },
                        "413": { "description": "Batch too large" }
                    }
                }
            },
            "/api/v1/scan/cdr": {
                "post": {
                    "summary": "Scan a payload and return a disarmed, re-scanned copy (CDR)",
                    "requestBody": { "content": { "*/*": {} } },
                    "responses": {
                        "200": { "description": "Original report plus CDR outcome; deliverable only when the rebuilt payload re-scanned clean", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/CdrResponse" } } } },
                        "400": { "description": "Empty payload" },
                        "403": { "description": "CDR disabled by configuration" }
                    }
                }
            },
            "/api/v1/feedback": {
                "post": {
                    "summary": "Label a scan outcome as false positive or false negative",
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/FeedbackRequest" } } }
                    },
                    "responses": {
                        "202": { "description": "Feedback recorded", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/FeedbackRecord" } } } },
                        "400": { "description": "Missing scan_id or invalid body" },
                        "403": { "description": "Feedback disabled by configuration" }
                    }
                },
                "get": {
                    "summary": "Feedback counters and recent records",
                    "parameters": [ { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 0, "maximum": 500, "default": 50 } } ],
                    "responses": {
                        "200": { "description": "Feedback summary", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/FeedbackSummary" } } } }
                    }
                }
            },
            "/api/v1/rules/reload": { "post": { "summary": "Hot-reload YARA rules", "responses": { "200": { "description": "OK" } } } },
            "/api/v1/rules/rollback": { "post": { "summary": "Roll back to the previous rule set", "responses": { "200": { "description": "OK" }, "409": { "description": "Nothing to roll back" } } } },
            "/api/v1/rules/redo": { "post": { "summary": "Re-apply a rolled-back rule set", "responses": { "200": { "description": "OK" }, "409": { "description": "Nothing to redo" } } } },
            "/api/v1/report/summary": { "get": { "summary": "Scan summary statistics (report.api_enabled)", "responses": { "200": { "description": "OK" }, "503": { "description": "No report store configured" } } } },
            "/api/v1/report/recent": { "get": { "summary": "Recent scan records (report.api_enabled)", "responses": { "200": { "description": "OK" }, "503": { "description": "No report store configured" } } } },
            "/api/v1/report/trend": { "get": { "summary": "Hourly trend data (report.api_enabled)", "responses": { "200": { "description": "OK" }, "503": { "description": "No report store configured" } } } },
            "/api/v1/openapi.json": { "get": { "summary": "This document", "responses": { "200": { "description": "OK" } } } }
        },
        "security": [ { "bearerAuth": [] } ],
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "API key from acl.toml (acl.api_key); returned 401 otherwise"
                }
            },
            "schemas": {
                "AsyncScanRequest": {
                    "type": "object",
                    "required": ["body_b64"],
                    "properties": {
                        "body_b64": { "type": "string", "description": "Base64-encoded payload" },
                        "content_type": { "type": "string" },
                        "callback_url": { "type": "string", "description": "Optional result callback" }
                    }
                },
                "BatchScanRequest": {
                    "type": "object",
                    "required": ["items"],
                    "properties": {
                        "items": { "type": "array", "items": { "$ref": "#/components/schemas/BatchItem" } }
                    }
                },
                "BatchItem": {
                    "type": "object",
                    "properties": {
                        "body_b64": { "type": "string" },
                        "content_type": { "type": "string" }
                    }
                },
                "TaskAccepted": {
                    "type": "object",
                    "properties": { "task_id": { "type": "string" }, "status": { "type": "string" } }
                },
                "Task": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "status": { "type": "string", "enum": ["pending", "running", "completed", "failed"] },
                        "report": { "$ref": "#/components/schemas/ScanReport" },
                        "error": { "type": "string" }
                    }
                },
                "CdrResponse": {
                    "type": "object",
                    "properties": {
                        "report": { "$ref": "#/components/schemas/ScanReport" },
                        "deliverable": { "type": "boolean", "description": "True only when the rebuilt payload re-scanned clean" },
                        "reason": { "type": "string", "enum": ["disabled", "unsupported_type", "too_large", "malformed", "limit_exceeded", "rescan_not_clean", "output_too_large"] },
                        "removals": { "type": "array", "items": { "$ref": "#/components/schemas/Removal" } },
                        "original_len": { "type": "integer" },
                        "sanitized_len": { "type": "integer" },
                        "rescan_verdict": { "type": "string", "enum": ["clean", "suspicious", "malicious", "error"] },
                        "sanitized_b64": { "type": "string", "description": "Base64 of the rebuilt payload; present only when deliverable" }
                    }
                },
                "Removal": {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string", "enum": ["script", "event_handler", "external_entity", "stylesheet", "pdf_keyword", "archive_entry", "conditional_comment"] },
                        "location": { "type": "string", "description": "Construct name or archive entry path; never payload bytes" },
                        "offset": { "type": "integer" },
                        "count": { "type": "integer" }
                    }
                },
                "FeedbackRequest": {
                    "type": "object",
                    "required": ["scan_id", "label"],
                    "properties": {
                        "scan_id": { "type": "string", "description": "Scan report id being labeled" },
                        "label": { "type": "string", "enum": ["false_positive", "false_negative"] },
                        "note": { "type": "string", "description": "Optional operator note; must not contain payload data" },
                        "engine": { "type": "string", "description": "Engine that produced the disputed finding" }
                    }
                },
                "FeedbackRecord": {
                    "type": "object",
                    "properties": {
                        "scan_id": { "type": "string" },
                        "label": { "type": "string", "enum": ["false_positive", "false_negative"] },
                        "note": { "type": "string" },
                        "engine": { "type": "string" },
                        "created_at": { "type": "string", "format": "date-time" }
                    }
                },
                "FeedbackSummary": {
                    "type": "object",
                    "properties": {
                        "false_positives": { "type": "integer", "format": "int64" },
                        "false_negatives": { "type": "integer", "format": "int64" },
                        "recent": { "type": "array", "items": { "$ref": "#/components/schemas/FeedbackRecord" } }
                    }
                },
                "ScanReport": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "verdict": { "type": "string", "enum": ["clean", "suspicious", "malicious", "error"] },
                        "score": { "type": "number" },
                        "findings": { "type": "array", "items": { "type": "object" } },
                        "action": { "type": "string", "enum": ["allow", "monitor", "quarantine", "block"] },
                        "shadowed": { "type": "boolean" },
                        "cached": { "type": "boolean" }
                    }
                }
            }
        }
    })
}
