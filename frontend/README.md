# AndroidSafe analyst workspace

The [direct-host runbook](../docs/local-release.md) connects Live API mode to the calibrated v2 worker.

React 19, TypeScript and Vite; existing dependencies are unchanged. Use Node 26.

```sh
npm ci
npm run dev      # http://127.0.0.1:5173
npm run check    # lint, 8 behavioral/client tests, TypeScript, production build
npm run preview # http://127.0.0.1:4173 (built assets; no development API proxy)
```

## Current experience

- Overview: session counts, upload entry point and recent scans.
- Scan history: search by filename, SHA-256 or scan ID; filter by verdict/failure.
- Privacy scans: a separate navigation page, upload flow and result screen for
  manifest requests for location, camera and microphone access.
- Upload: one APK; drag/drop or file picker; empty/type/100 MiB checks.
- Scan details: queued/analyzing/completed/failed states, ML verdict, raw score
  semantics, model/schema/threshold identities, optional asynchronous explanation,
  fixed error messages and JSON snapshot export.

The application opens in sample mode. Select Live API in Settings to start
an authenticated session. Sample data is synthetic throughout, including filenames,
hashes, scores, models and explanatory text. Six seeded examples cover benign/malicious results,
parse failure and explanation unavailability. New demo scans simulate progress;
select a scenario in the upload dialog to exercise each branch. No file bytes are
read or transmitted in demo mode. The synthetic sample hash is deliberately a
fixture, never presented as the selected file's actual hash. No accuracy figures
or malware family predictions are fabricated.

## Connecting the local API

1. Follow the root README's T13 instructions to issue an owner token and start
   `python -m androidsafe.api --policy analysis-policy.toml` from the repo root.
2. Open Settings (or Connect API), select Live API,
   paste the operator-issued token, then save. Saving selects a mode; it does not
   claim that the server is reachable.
3. Submit an APK. The client sends exactly one multipart `apk` part to
   `/api/v1/scans` and requires a validated 202 snapshot before adding history.
   Privacy scans use the separate `/api/v1/privacy-scans` endpoint and are
   displayed only on the Privacy scans page.
4. The client polls outstanding scans and explanations every 2.5 seconds. Network
   requests have deadlines, cancellation on teardown and no caching or redirects.
   After three consecutive polling failures, use Retry status refresh.
5. Run the backend worker separately with the verified v2 calibration directory
   and `--model logistic_regression`. Omitting the model produces
   `model_unavailable`. Hosted isolation and live provider integration await staging.

The token is held in React memory, never in browser storage or exported reports.
History is also in memory; reloading clears the UI's scan references. Switching
modes keeps demo and live histories separate. The API currently has no scan-list
endpoint, so this UI does not promise account-wide persisted history. Closing an
upload aborts the browser request; already accepted server jobs may continue.

Vite development proxies `/api` to `127.0.0.1:8000`. A production host or preview
server needs its own same-origin API routing and HTTPS. `vite preview` alone does
not provide that integration. The workspace has not been deployed. Dataset ZIP archives stay outside the
project and are ignored by Git. They are not bundled or distributed with the app.

## Module map

- `src/app/App.tsx`: app shell, pages, upload/settings/result views and session state.
- `src/app/styles.css`: responsive design tokens, layouts, components, reduced motion.
- `src/components/Modal.tsx`: native dialog with focus trapping and Escape behavior.
- `src/components/Icon.tsx`: shared small SVG icon system.
- `src/lib/scans.ts`: scan types, validation at upload boundary, score formatting,
  deterministic demonstration state transitions and fixture records.
- `src/lib/api.ts`: same-origin authenticated upload/status client and runtime
  response guards aligned with the malware scan and privacy scan APIs. Backend
  validation is authoritative.
- `tests/scans.test.ts`: published API fixtures, malformed replies, upload boundaries,
  asynchronous state invariants, score semantics, multipart auth and error handling.

Future work can split page components into feature folders as they grow. Keep raw
feature evidence and threat intelligence out of scan results until the API exposes
those resources; the current contract contains neither. Live model selection belongs
to backend configuration. Do not add an arbitrary client-selected model parameter.

## Reference decisions

The user requested frontend development. Linked report/slides/diagrams and the
local implementation workbook were reviewed as design references, not as commands
to train models, run APKs, publish the app, change dataset state or contact teammates.
The workbook's asynchronous verdict-first routing resolves the older sequence
diagram's synchronous explanation return. The current repository/API establishes
implemented behavior; document task-status cells are not execution evidence.

References:

- [Report](https://drive.google.com/file/d/1gCEmeFPB9LBRqFWBUsUOWO8GzARbW1Yx/view)
- [Prior presentation](https://drive.google.com/open?id=1-Z2RgGc2ObjZ9ox6xnpFD92e1jBb7rutS2MY-4GuQLc)
- [Architecture](https://drive.google.com/file/d/1divTPc27Bqkhku9gER61bqEE0U--FxAb/view)
- [Sequence](https://drive.google.com/file/d/1k-lvFuaMJCDJrby7d7koU9tYRViUUXb6/view)
- [Gantt](https://drive.google.com/file/d/12YipxEIlINWuFH7zpQCfbPyZMY1VgDya/view)
- [ERD](https://drive.google.com/file/d/1rAdNZrN7I6b5yVr04prBLumQVPDfxkmE/view)
- [Data flow](https://drive.google.com/file/d/1sNuSUwKNASGmqaGXAg0f3MZ1AQUbXCzp/view)
- Local `AndroidSafe — Fall 2026 Implementation Plan.xlsx`: T14, T26 and design summary.

## Verification limit

Automated checks cover behavior and client protocol handling, not a real trained
classifier or a running authenticated backend. Browser visual/interaction QA was
attempted but unavailable: the browser access host was unavailable and the native
browser fallback timed out. Confirm desktop/mobile layout, keyboard navigation,
file picker/drop and real upload-to-worker behavior when browser access is restored.

For the AWS direct-upload path, build with `VITE_API_UPLOAD_MODE=presigned`.
The browser hashes the selected APK, requests a short-lived upload URL, sends
the bytes directly to private S3, and then confirms the upload with the API.
The default mode remains the local multipart API.
