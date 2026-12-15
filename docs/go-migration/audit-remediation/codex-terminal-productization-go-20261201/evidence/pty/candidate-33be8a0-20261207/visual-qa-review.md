# Independent visual QA: candidate 33be8a004

The independent reviewer inspected the corrected candidate PTY screenshots/transcripts, the real-root service state, and the disposable component-source setup flow.

## Finding

**Captured UI subset: PASS.** The 40×24 English home showed Xray active, Reality+raw, port 8443, and three users. The 80×24 maintenance page showed the manager-source state and five concise tasks. The component-source input, default-No confirmation, and saved-result screens matched the PTY transcript and had clear local layering. The success result states that the signed source is saved and leaves applying an update as a separate action.

The component setup evidence is for a disposable `/tmp` root and uses `updates.example.invalid`; it proves configuration persistence only. It does not prove source reachability, signature validation, update download, or application. The home/maintenance run used the actual service root and displayed Xray active; the setup runs used a separate disposable root, whose initial service state was unknown. Xray config and metadata hashes were unchanged across the real-root read-only screens, and service states were unchanged.

## Design observations and limits

- The maintenance, input, confirmation, and result pages align with the selected local-layer background direction.
- At 40 columns, the home footer/prompt appears fragmented across three gray-backed lines; density is somewhat choppy.
- The maintenance page has substantial lower whitespace, though the short task list remains readable.
- The corrected evidence proves only the captured subset. It does not prove all 18 screens, other widths, all locale layouts, cancellation/EOF no-write paths, or update application.
- The six-language PTY transcripts were captured in a follow-up run and verify the localized save result at 80×24. They do not establish Persian bidi shaping/order in a real terminal.

The reviewer found the original remote absolute-path checksum file inadequate as a local artifact index. This evidence folder therefore carries a regenerated relative-path SHA-256 index covering its transcripts, screenshots, manifests, and notes.
