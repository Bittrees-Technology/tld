// Reserved ISO value keeps the signed v1 policy readable by existing consumers.
// It means no policy deadline; it is not a grant/session lifetime.
export const NO_POLICY_EXPIRY = '9999-12-31T23:59:59.999Z';
export const NO_CHAIN_EXPIRY = (1n << 64n) - 1n;
export const isNonExpiringPolicy = value => value === NO_POLICY_EXPIRY;
export function policyDeadline(value){
 if(isNonExpiringPolicy(value))return Infinity;
 const n=Date.parse(value);if(!Number.isFinite(n))throw Error('Invalid policy expiry');return n;
}
export const policyExpirySeconds = value => isNonExpiringPolicy(value) ? NO_CHAIN_EXPIRY : BigInt(Math.floor(policyDeadline(value)/1000));
export const policyExpiryLabel = value => isNonExpiringPolicy(value) ? 'No expiry' : 'Valid until '+new Date(value).toLocaleString();
