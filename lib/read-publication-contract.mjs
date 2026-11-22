// Canonical Roles-owned command contract, packaged with the reviewed reader.
import * as roles from './roles-read-assurance-vendor.mjs';
export const parseReadPublicationCommand=(...args)=>roles.parseReadPublicationCommand(...args);
export const readPublicationCommandDigest=(...args)=>roles.readPublicationCommandDigest(...args);
export const readPublicationProposal=(...args)=>roles.readPublicationProposal(...args);
export const registerReadPublicationIntent=(...args)=>roles.registerReadPublicationIntent(...args);
export const readPublicationIntent=(...args)=>roles.readPublicationIntent(...args);
export const parseReadPublicationReceipt=(...args)=>roles.parseReadPublicationReceipt(...args);
