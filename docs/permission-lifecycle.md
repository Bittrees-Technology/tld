# Controller policy renewal and impact review

Choose individual grants to extend to the draft policy expiry. Unselected grants keep their original expiry, including expired grants. Validation lists expiring grants, removed scopes and grants, and digest-bound administration records that need renewed approval. Editing the draft clears the displayed validation. All proposals still pass existing server validation and require controller Safe signatures, successful execution and finality before activation.

The administration template accepts an explicit wallet, exact catalog role IDs and delegation depth 0–3. It preserves unrelated policy content. It does not silently enroll Gov or Research: missing source enrollment appears in the impact report. Before adding a source scope, review its existing administrators and source enforcement adapter. The Roles catalog copy must remain byte-identical; the companion contract test checks this.

MCP `controller_validate_policy` returns the same impact report as the browser. No sign, execute, activate or automatic renewal tool is added. Tests cover selected-grant renewal, immutable inputs, exact boundaries, invalid selections, browser review invalidation, and existing controller proof checks.

No schema migration or environment change is needed. Security headers have one definition per header; the strict no-referrer policy is retained.
