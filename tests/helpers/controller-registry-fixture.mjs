// Explicit test ports for exercising older schema/transaction/CAS invariants.
// These are not reviewed continuity evidence. Production uses rejecting defaults.
export const registryFixture={continuity:async()=>{},verifyCurrent:async()=>({fixture:true})};
