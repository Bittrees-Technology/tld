import {normalize} from 'viem/ens';
import {networkClient,networkService} from './safe-network.mjs';
import {
  createPublicClient,
  http,
  parseAbi,
  namehash,
  getAddress,
  zeroAddress,
} from "viem";
import { mainnet } from "viem/chains";
import { canonicalDomain } from "./domains.mjs";
export const ENS_REGISTRY = "0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e";
export const NAME_WRAPPER = "0xD4416b13d2b3a9aBae7AcD5D6C2BbDBE25686401";
export const SAFE_SERVICE = "https://api.safe.global/tx-service/eth";
const ensAbi = parseAbi([
  "function owner(bytes32) view returns(address)",
  "function resolver(bytes32) view returns(address)",
]);
const wrapperAbi = parseAbi([
  "function getData(uint256) view returns(address,uint32,uint64)",
]);
const resolverAbi = parseAbi(["function addr(bytes32) view returns(address)"]);
const safeAbi = parseAbi([
  "function getOwners() view returns(address[])",
  "function getThreshold() view returns(uint256)",
  "function nonce() view returns(uint256)",
  "function VERSION() view returns(string)",
]);
const nonzero = (v) =>
  v && v.toLowerCase() !== zeroAddress ? getAddress(v) : null;
const same = (a, b) => a?.toLowerCase() === b?.toLowerCase();
const stamp = () => new Date().toISOString();
let sharedClient;
export function ethereumClient() {
  return sharedClient??=createPublicClient({
    chain: mainnet,
    ccipRead: false,
    transport: http(
      process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
      { timeout: 8000, retryCount: 0, batch: {wait:10,batchSize:50} },
    ),
  });
}
export async function chainSnapshot(client,expectedChainId=1) {
 if(client===sharedClient||client===networkClient(expectedChainId))return cachedObservation("chain-snapshot:"+expectedChainId,()=>readChainSnapshot(client,expectedChainId),Date.now(),3000);
 return readChainSnapshot(client,expectedChainId);
}
async function readChainSnapshot(client,expectedChainId=1) {
  const [chainId, block] = await Promise.all([
    client.getChainId(),
    client.getBlock({ blockTag: "latest" }),
  ]);
  if (chainId !== expectedChainId) throw Error("RPC network does not match the selected chain.");
  if (
    block.number === null ||
    !block.hash ||
    Math.abs(Date.now() / 1000 - Number(block.timestamp)) > 300
  )
    throw Error("Ethereum block is unavailable or stale.");
  return {
    blockNumber: block.number,
    blockHash: block.hash,
    blockTime: new Date(Number(block.timestamp) * 1000).toISOString(),
  };
}
export async function readEns(name, { client = ethereumClient(), allowExternal=false } = {}) {
  name = allowExternal ? normalize(name.trim()) : canonicalDomain(name);
  const snapshot = await chainSnapshot(client),
    node = namehash(name),
    read = (address, abi, functionName, args) =>
      retryBlockRead(()=>client.readContract({
        address,
        abi,
        functionName,
        args,
        blockNumber: snapshot.blockNumber,
      }));
  const [owner, resolver] = await Promise.all([
    read(ENS_REGISTRY, ensAbi, "owner", [node]),
    read(ENS_REGISTRY, ensAbi, "resolver", [node]),
  ]);
  const result = {
    name,
    chainId: 1,
    node,
    source: "Ethereum ENS Registry",
    registry: ENS_REGISTRY,
    checkedAt: stamp(),
    ...snapshot,
    blockNumber: String(snapshot.blockNumber),
    registryOwner: nonzero(owner),
    resolver: nonzero(resolver),
    wrapped: same(owner, NAME_WRAPPER),
    wrapper: null,
    resolution: {
      status: "no-resolver",
      address: null,
      method: "direct-ETH-record",
    },
    status: "observed",
    candidates: [],
  };
  if (result.wrapped) {
    try {
      const [wrappedOwner, fuses, expiry] = await read(
        NAME_WRAPPER,
        wrapperAbi,
        "getData",
        [BigInt(node)],
      );
      result.wrapper = {
        status: "observed",
        owner: nonzero(wrappedOwner),
        fuses: Number(fuses),
        expiry: String(expiry),
        parentCanControl: (Number(fuses) & 65536) === 0,
        expiryPassed:
          BigInt(expiry) > 0n &&
          BigInt(expiry) <= BigInt(Math.floor(Date.now() / 1000)),
      };
    } catch {
      result.wrapper = {
        status: "unavailable",
        error: "Name Wrapper data could not be read.",
      };
      result.status = "partial";
    }
  }
  if (result.resolver) {
    try {
      const value = nonzero(
        await read(result.resolver, resolverAbi, "addr", [node]),
      );
      result.resolution = {
        status: value ? "observed" : "unset",
        address: value,
        method: "direct-ETH-record",
      };
    } catch {
      result.resolution = {
        status: "unavailable",
        address: null,
        method: "direct-ETH-record",
        error:
          "Direct ETH record unavailable; off-chain and wildcard resolution are not followed.",
      };
      result.status = "partial";
    }
  }
  const add = (address, relationship) => {
    if (!address) return;
    const existing = result.candidates.find((c) => same(c.address, address));
    if (existing) existing.relationships.push(relationship);
    else
      result.candidates.push({
        address,
        chainId: 1,
        relationships: [relationship],
      });
  };
  if (result.wrapped && result.wrapper?.status === "observed")
    add(result.wrapper.owner, "Wrapped owner");
  else if (!result.wrapped) add(result.registryOwner, "Registry owner");
  add(result.resolution.address, "ETH address record");
  return result;
}
async function mapLimit(values, limit, fn) {
  let cursor = 0;
  const results = Array(values.length);
  await Promise.all(
    Array.from({ length: Math.min(limit, values.length) }, async () => {
      while (cursor < values.length) {
        const index = cursor++;
        results[index] = await fn(values[index], index);
      }
    }),
  );
  return results;
}
let nextSafeRequest = 0;
async function proposerPage(url, fetchImpl) {
  async function request() {
    // Pace public Safe API calls and share per-owner pages across Safe lookups.
    if (fetchImpl === fetch) {
      const delay = Math.max(0, nextSafeRequest - Date.now());
      if (delay > 15000)
        throw Error("Proposer lookup queue is busy. Refresh to retry.");
      nextSafeRequest = Date.now() + delay + 1100;
      if (delay) await new Promise((resolve) => setTimeout(resolve, delay));
    }
    const headers = { Accept: "application/json" };
    if (process.env.SAFE_TRANSACTION_API_KEY)
      headers.Authorization = "Bearer " + process.env.SAFE_TRANSACTION_API_KEY;
    const r = await fetchImpl(url, {
      headers,
      signal: AbortSignal.timeout(7000),
      redirect: "error",
    });
    if (!r.ok) throw Error(`Safe proposer service returned HTTP ${r.status}.`);
    return { body: await r.json(), fetchedAt: stamp() };
  }
  return fetchImpl === fetch
    ? cachedObservation("delegate-page:" + url.href, request)
    : request();
}
export async function readProposers(
  address,
  owners,
  { fetchImpl = fetch, now = Date.now(), service = SAFE_SERVICE } = {},
) {
  address = getAddress(address);
  const currentOwners = new Set(owners.map((o) => o.toLowerCase()));
  const queries = [
    { safe: address },
    ...owners.slice(0, 12).map((owner) => ({ delegator: getAddress(owner) })),
  ];
  let incomplete = owners.length > 12;
  const issues = [];
  const observedTimes = [];
  const results = await mapLimit(queries, 4, async (filter) => {
    const rows = [];
    try {
      for (let page = 0; page < 3; page++) {
        const url = new URL(service + "/api/v2/delegates/");
        for (const [k, v] of Object.entries(filter)) url.searchParams.set(k, v);
        url.searchParams.set("limit", "100");
        url.searchParams.set("offset", String(page * 100));
        const pageResult = await proposerPage(url, fetchImpl);
        const body = pageResult.body;
        observedTimes.push(Date.parse(pageResult.fetchedAt));
        if (
          !Number.isSafeInteger(body.count) ||
          body.count < 0 ||
          !Array.isArray(body.results) ||
          body.results.length > 100 ||
          !(body.next === null || typeof body.next === "string")
        )
          throw Error("Safe proposer service returned an invalid response.");
        for (const item of body.results) {
          const delegate = getAddress(item.delegate),
            delegator = getAddress(item.delegator),
            safe = item.safe ? getAddress(item.safe) : null;
          const expiry = item.expiryDate ? Date.parse(item.expiryDate) : null;
          if (expiry !== null && !Number.isFinite(expiry))
            throw Error("Invalid delegate expiry.");
          if (safe && !same(safe, address)) continue;
          const ownerCurrent = currentOwners.has(delegator.toLowerCase());
          const expired = expiry !== null && expiry <= now;
          rows.push({
            delegate,
            delegator,
            safe,
            label: String(item.label || "").slice(0, 200),
            expiresAt: expiry === null ? null : new Date(expiry).toISOString(),
            scope: safe ? "safe" : "owner-wide",
            status: expired
              ? "expired"
              : ownerCurrent
                ? "current"
                : "delegator-not-current-owner",
          });
        }
        if (!body.next) {
          if (body.count > page * 100 + body.results.length)
            throw Error("Incomplete proposer pagination.");
          return { rows, complete: true };
        }
        const next = new URL(body.next, service + "/");
        if (
          next.origin !== new URL(service).origin ||
          next.pathname !== new URL(service + "/api/v2/delegates/").pathname
        )
          throw Error("Unexpected proposer pagination origin.");
      }
      return { rows, complete: false };
    } catch (e) {
      return {
        rows,
        complete: false,
        error:
          e.name === "TimeoutError"
            ? "Safe proposer service timed out."
            : e.message || "Safe proposer service unavailable.",
      };
    }
  });
  const unique = new Map();
  for (const r of results) {
    if (!r.complete) incomplete = true;
    if (r.error) issues.push(r.error);
    for (const row of r.rows)
      unique.set(
        [
          row.delegate.toLowerCase(),
          row.delegator.toLowerCase(),
          row.safe?.toLowerCase() || "*",
        ].join(":"),
        row,
      );
  }
  return {
    source: service + "/api/v2/delegates/",
    checkedAt: new Date(Math.min(Date.now(), ...observedTimes)).toISOString(),
    status: results.every((r) => r.error)
      ? "unavailable"
      : incomplete
        ? "partial"
        : "complete",
    ownersChecked: Math.min(12, owners.length),
    ownerCount: owners.length,
    delegates: [...unique.values()],
    issues: [...new Set(issues)],
    note: "Delegates can propose through the Safe service. They are not additional signers. Owner-wide delegates are included for current owners.",
  };
}
export async function readSafe(
  address,
  { chainId=1, includeProposers=true, client = chainId===1?ethereumClient():networkClient(chainId), fetchImpl = fetch } = {},
) {
  address = getAddress(address.toLowerCase());
  const snapshot = await chainSnapshot(client,chainId),
    base = {
      address,
      chainId,
      checkedAt: stamp(),
      ...snapshot,
      blockNumber: String(snapshot.blockNumber),
      source: "Network contract calls",
      owners: null,
      threshold: null,
      nonce: null,
      version: null,
      proposers: null,
    };
  const code = await retryBlockRead(()=>client.getBytecode({
    address,
    blockNumber: snapshot.blockNumber,
  }));
  if (!code || code === "0x")
    return {
      ...base,
      status: "no-contract",
      note: "No contract code at this address on the selected network.",
    };
  if (/^0xef0100[0-9a-f]{40}$/i.test(code))
    return {
      ...base,
      status: "delegated-account",
      delegationTarget: getAddress("0x" + code.slice(8)),
      note: "EIP-7702 delegated account; not identified as a Safe by this check.",
    };
  let owners, threshold;
  try {
    [owners, threshold] = await Promise.all(
      ["getOwners", "getThreshold"].map((functionName) =>
        retryBlockRead(()=>client.readContract({
          address,
          abi: safeAbi,
          functionName,
          blockNumber: snapshot.blockNumber,
        })),
      ),
    );
    if (
      !Array.isArray(owners) ||
      owners.length === 0 ||
      owners.length > 256 ||
      BigInt(threshold) < 1n ||
      BigInt(threshold) > BigInt(owners.length)
    )
      throw Error("Invalid Safe interface values");
    owners = owners.map((a) => getAddress(a));
    if (new Set(owners.map((a) => a.toLowerCase())).size !== owners.length)
      throw Error("Duplicate owners");
  } catch {
    return {
      ...base,
      status: "unavailable",
      note: "Contract exists, but Safe owners and threshold could not be read. It may not implement the Safe interface.",
    };
  }
  const [nonce, version, proposers] = await Promise.all([
    retryBlockRead(()=>client.readContract({
        address,
        abi: safeAbi,
        functionName: "nonce",
        blockNumber: snapshot.blockNumber,
      }))
      .then(String)
      .catch(() => null),
    retryBlockRead(()=>client.readContract({
        address,
        abi: safeAbi,
        functionName: "VERSION",
        blockNumber: snapshot.blockNumber,
      }))
      .then((v) => String(v).slice(0, 40))
      .catch(() => null),
    includeProposers?readProposers(address, owners, { fetchImpl,service:networkService(chainId) }):Promise.resolve(null),
  ]);
  return {
    ...base,
    status: "observed",
    owners,
    threshold: Number(threshold),
    nonce,
    version,
    proposers,
    note: "Owners and threshold read from the Safe interface at this block. This is not a bytecode audit or a service permission grant.",
  };
}
const cache = new Map();
export async function cachedObservation(key, read, now = Date.now(),ttl=30000) {
  const old = cache.get(key);
  if (old && now - old.started < ttl) return old.promise;
  // Bound memory and deduplicate concurrent lookups. Errors are never cached as empty data.
  if (cache.size >= 200) cache.delete(cache.keys().next().value);
  const entry = { started: now, promise: null };
  entry.promise = read().catch((e) => {
    if (cache.get(key) === entry) cache.delete(key);
    throw e;
  });
  cache.set(key, entry);
  return entry.promise;
}

// Retry the exact pinned block; never mix latest-state reads into a snapshot.
export async function retryBlockRead(read,{wait=ms=>new Promise(resolve=>setTimeout(resolve,ms))}={}){
 for(let attempt=0;;attempt++){
  try{return await read()}catch(error){
   if(attempt>=2||!/block not found|header not found|unknown block/i.test(error.message||''))throw error;
   await wait(300*(attempt+1));
  }
 }
}
export const observedEns=name=>cachedObservation('ens:'+name,()=>readEns(name));
export const observedSafe=(address,chainId=1)=>cachedObservation('safe:'+chainId+':'+address.toLowerCase(),async()=>{
 const state=await readSafe(address,{chainId});
 if(state.status!=='observed')throw Error('Safe state unavailable');
 return state;
});

export function invalidateSafeObservations(){
 for(const key of cache.keys())if(key.startsWith('safe:')||key.startsWith('dashboard-')||key.startsWith('delegate-page:'))cache.delete(key);
}
