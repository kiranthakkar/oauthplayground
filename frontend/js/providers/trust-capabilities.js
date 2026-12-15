// Provider-supplied capabilities drive navigation; classification is compatibility, not provenance.
export const OCI_CAPABILITIES=[
  {id:'idjag-inbound',label:'ID-JAG inbound',group:'ID-JAG',direction:'inbound',description:'Redeem an ID-JAG for an OAuth access token.'},
  {id:'idjag-outbound',label:'ID-JAG outbound',group:'ID-JAG',direction:'outbound',description:'Issue an ID-JAG from a source-domain ID token.'},
  {id:'jwt-oauth',label:'JWT → OAuth / UPST',group:'Token Exchange',description:'One User trust supports JWT exchange for OAuth access tokens and UPST. Configure shared issuer verification, allowed clients and user mapping here.'},
  {id:'jwt-rpst',label:'JWT → RPST',group:'Token Exchange'},
];
export function trustCapabilities(trust){
  if(trust?.type!=='JWT')return [];
  const rows=Array.isArray(trust.idJagClients)?trust.idJagClients:[];const found=[];
  if(trust.idJagEnabled===true){
    if(rows.some(row=>row.idJagOauthClientIds?.length&&row.inboundIdJagCrossDomainClientId?.length))found.push('idjag-inbound');
    if(rows.some(row=>row.idJagOauthClientIds?.length&&row.outboundIdJagPermittedScopes?.length&&row.outboundIdJagPermittedResources?.length))found.push('idjag-outbound');
  }
  if(trust.subjectType==='Resource')found.push('jwt-rpst');
  else if(trust.subjectType==='User'&&(trust.subjectMappingAttribute||trust.impersonationServiceUsers?.length))found.push('jwt-oauth');
  return found;
}
// Retain the old UPST destination as an alias; it never opens a second draft.
export const canonicalTrustCapability=id=>id==='jwt-upst'?'jwt-oauth':id;
export const capabilityLabel=id=>OCI_CAPABILITIES.find(item=>item.id===canonicalTrustCapability(id))?.label||id;
export function capabilitySummary(trust){
  const found=trustCapabilities(trust);
  return found.length?found.map(capabilityLabel).join(' · '):trust?.idJagEnabled?'ID-JAG enabled · incomplete direction policy':'Other / unclassified';
}
