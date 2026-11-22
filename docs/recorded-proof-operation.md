# One-source recorded approval operation — local source only

`createRecordedProofOperation(boundedTransport)` wraps an already configured,
bounded source. It creates no provider, fallback, polling job or paid resource.
It shares only RAW `eth_call`, `eth_getCode` and `eth_getStorageAt` values for
explicit block numbers fenced by that operation's freshly observed block hash.
Full call parameters form the key; hex case is normalized. Each caller decodes
its own ABI. State overrides, unknown/dynamic blocks and unfamiliar call fields
are not reused. A changed or unavailable canonical observation invalidates the
relevant anchors. Every head, canonical block check, receipt, transaction and
log remains an actual underlying request. Healthy/deadline checks also run on
cache hits. Entries are limited to 512 and cached values to 2 MiB; the existing
128-wire-request, 12-second and 2-MiB source limits remain unchanged. Closing an
operation discards its cache. No policy, permission, session or decision cache is
created.

`activateLegacyEmailDeliveryOperation` is a dormant positive orchestrator using
that single source and the existing strict supplemental store/native verifier.
It reconciles a saved immutable receipt before any RPC. Otherwise it collects
actual dependencies before proof, verifies native execution and controller ENS
on the same client, then collects again. Both collections retain one conservative
original operation time and its five-second expiry; nothing is re-dated. The
store's final CAS reuses the exact actual post-proof witness while independently
rechecking current locked DB rows and expiry at DB clock. There is no third chain
collection. No route imports or enables this operation yet.

## Reproducible local compatibility checks

Run against the existing authorized Roles checkout, using only local fake fetch
responses and fixture databases:

```
node scripts/measure-recorded-proof-budget.mjs --roles-repo /existing/roles
node scripts/exercise-recorded-publication-fixture.mjs --roles-repo /existing/roles
```

The actual Roles bounded transport, actual registry reader and dependency
collectors, TLD native verifier, and existing TLD wrapped-ENS reader are used.
The fixture injects synthetic registry deployment code pins and block/transaction
responses. Official Safe code bytes are retained. No live fetch path is used.

Measured two-owner/wrapped-ENS positive flow after Roles removes duplicate fresh
initial observations through private same-client provenance:

| Stage | Cumulative wire requests |
| --- | ---: |
| Before-proof dependency collection | 66 |
| Native proof and controller ENS verification | 115 |
| After-proof dependency collection | 125 |

Without the operation cache, the same bounded flow fails during proof at the
128-request limit. Cache alone before the private-provenance correction still
fails; its deterministic lower bound was 131 requests. The source correction
reuses each registry reader invocation's OWN fresh observations, rather than
caching or skipping later head/canonical checks.

The real local database publication fixture succeeds at 125 wire requests with
exactly two collections. It preserves V2/common-source state and reconciles a
repeat without additional RPC. Measured response bytes are about 267 KB in this
fixture. Registry bytecode and block bodies are synthetic, so this is a response
size lower bound, not a provider usage or latency claim. This measurement covers
the two-owner configuration only; other configurations must pass the same hard
bounds and can fail closed. Real provider timing, response size, account billing,
recurring cost coverage, credentials and current production state remain external
gates. Passing these checks does not stage, sign, publish or activate anything.

Initial V2 activation still requires the separately reviewed genuine bootstrap
observer/initializer; healthy watch state cannot be manufactured from these
fixture checks.
