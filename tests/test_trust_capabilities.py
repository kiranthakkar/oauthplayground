"""Capability-specific trusts, narrow SCIM updates, and preservation under shared use."""
import copy
import json
import unittest
from unittest.mock import patch
from backend.providers.adapters import _trust_capabilities as capabilities
from backend.providers.adapters.oci_iam import trust_view
from backend.providers.errors import ProviderError
from backend.providers.service import ProviderService
from test_providers import FakeManagement, ENVS, Response
from test_directional_trust import edit


def jwt_edit(capability='jwt-oauth'):
    return {'capability':capability,'baseline':None,
      'common':{'name':'JWT trust','issuer':'https://issuer.example/','active':True,'description':'A reviewed shared trust'},
      'verification':{'keyMethod':'endpoint','publicKeyEndpoint':'https://issuer.example/keys','publicCertificate':''},
      'settings':{'oauthClients':['keep','remove'],'clientClaimName':'aud','clientClaimValues':['partner audience'],
        'subjectClaimName':'sub','subjectMappingAttribute':'userName','allowImpersonation':False,
        'impersonationServiceUsers':[],'impersonatingResource':'','claimValidations':[],
        'claimPropagations':[],'accountId':'','clockSkewSeconds':''}}

class CapabilityTests(unittest.TestCase):
    def setUp(self):
        self.api=FakeManagement();self.service=ProviderService()
        p=patch('backend.shared.transport.urlopen',side_effect=self.api.open);p.start();self.addCleanup(p.stop)
        self.payload={'providerId':'oci-iam','operationId':'idjag-trust-pair','mode':'source','environments':{'source':ENVS['source']},'fields':{'capabilityEdit':jwt_edit()}}
    @property
    def edit(self):return self.payload['fields']['capabilityEdit']
    def prepare(self):return self.service.prepare(self.payload)
    def apply(self,plan):return self.service.apply({k:self.payload[k] for k in ('providerId','operationId','mode','environments')}|{'planId':plan['id']})
    def existing(self):
        self.assertEqual(self.apply(self.prepare())['state'],'complete')
        saved=self.api.trusts['source']['source-new'];saved['unmanaged']={'retain':True}
        saved['idJagEnabled']=True;saved['idJagClients']=[{'idJagOauthClientIds':['idjag-client'],'inboundIdJagCrossDomainClientId':['source-client'],'futureSetting':'keep'}]
        self.edit['baseline']=trust_view(saved);self.payload['trustIds']={'source':'source-new'}
        return saved
    def test_inbound_edit_preserves_shared_oauth_upst_configuration(self):
        saved=self.existing()
        saved.update(allowImpersonation=True,
                     impersonationServiceUsers=[{'rule':'sub eq *','value':'existing-service-user'}],
                     accountId='existing-account',clockSkewSeconds=60)
        protected={key:copy.deepcopy(saved[key]) for key in (
            'subjectType','oauthClients','clientClaimName','clientClaimValues',
            'allowImpersonation','impersonationServiceUsers','accountId','clockSkewSeconds',
            'subjectClaimName','subjectMappingAttribute','publicKeyEndpoint')}
        inbound=edit('inbound');inbound['baseline']=trust_view(saved)
        inbound['common'].update(name=saved['name'],issuer=saved['issuer'],
                                 description='Update inbound client binding only',oauthClients=saved['oauthClients'])
        inbound['inbound'].update(publicKeyEndpoint=saved['publicKeyEndpoint'],
                                  subjectClaimName=saved['subjectClaimName'],subjectMappingAttribute=saved['subjectMappingAttribute'],
                                  subjectType='must-not-replace-saved-type')
        inbound['rows']=[{'idJagOauthClientIds':['idjag-client'],
                          'inboundIdJagCrossDomainClientId':['updated-source-client'],
                          'outboundIdJagPermittedScopes':[],'outboundIdJagPermittedResources':[]}]
        inbound['indices']=[0]
        self.payload['fields']={'trustEdits':{'source':inbound}}
        plan=self.prepare();operation=plan['operations'][0]
        self.assertEqual(operation['after']['subjectType'],'User')
        self.assertEqual(operation['method'],'PUT')
        self.assertEqual(operation['body']['subjectType'],'User')
        self.assertIn('jwt-oauth',capabilities.classify(operation['after']))
        self.assertEqual(self.apply(plan)['state'],'complete')
        for key,value in protected.items():
            with self.subTest(key=key):self.assertEqual(saved[key],value)
        self.assertEqual(saved['idJagClients'][0]['inboundIdJagCrossDomainClientId'],['updated-source-client'])
        self.assertEqual(saved['idJagClients'][0]['futureSetting'],'keep')
        self.assertIn('jwt-oauth',capabilities.classify(saved))

    def test_all_capabilities_described_without_exposing_provider_credentials(self):
        descriptor=self.service.descriptors()[0]
        self.assertEqual(len(descriptor['operations'][0]['capabilities']),4)
        user_caps=[item for item in descriptor['operations'][0]['capabilities'] if item['id'] in ('jwt-oauth','jwt-upst')]
        self.assertEqual([item['id'] for item in user_caps], ['jwt-oauth'])
        self.assertEqual(user_caps[0]['label'], 'JWT → OAuth / UPST')
        self.assertNotIn('synthetic-',json.dumps(descriptor))
    def test_oauth_and_upst_are_compatible_not_exclusive_labels(self):
        trust={'type':'JWT','subjectType':'User','subjectMappingAttribute':'userName','idJagEnabled':True,'idJagClients':[{'idJagOauthClientIds':['client'],'inboundIdJagCrossDomainClientId':['source'],'outboundIdJagPermittedScopes':['read'],'outboundIdJagPermittedResources':['api']}]}
        self.assertEqual(set(capabilities.classify(trust)),{'jwt-oauth','idjag-inbound','idjag-outbound'})
        self.assertEqual(capabilities.classify({'type':'SAML','subjectType':'User','idJagEnabled':True}),[])
        self.assertEqual(capabilities.classify({'type':'JWT','idJagEnabled':True}),[])
    def test_create_oauth_and_upst_are_read_only_until_reviewed_apply(self):
        for capability in ('jwt-oauth','jwt-upst'):
            with self.subTest(capability=capability):
                self.api.trusts['source'].clear();self.edit['capability']=capability
                count=len([r for r in self.api.requests if r.get_method()!='GET'])
                plan=self.prepare();body=plan['operations'][0]['body']
                self.assertEqual(body['subjectType'],'User');self.assertNotIn('idJagEnabled',body)
                self.assertEqual(body['allowImpersonation'],False)
                self.assertEqual(count,len([r for r in self.api.requests if r.get_method()!='GET']))
                self.assertEqual(self.apply(plan)['state'],'complete')
    def test_service_user_impersonation_is_explicit_and_requires_rules(self):
        self.edit['settings']['allowImpersonation']=True
        with self.assertRaises(ProviderError):self.prepare()
        self.edit['settings']['impersonationServiceUsers']=[{'index':None,'rule':'sub eq *','value':'existing-user-id'}]
        plan=self.prepare();self.assertEqual(plan['operations'][0]['body']['impersonationServiceUsers'],[{'rule':'sub eq *','value':'existing-user-id'}])
        self.assertEqual(self.apply(plan)['state'],'complete')
    def test_rpst_exposes_explicit_resource_and_optional_workload_claims(self):
        self.edit['capability']='jwt-rpst';settings=self.edit['settings']
        with self.assertRaises(ProviderError):self.prepare()
        settings.update(allowImpersonation=True,impersonatingResource='githubactions',oauthClients=[],claimPropagations=['ext_owner'],claimValidations=[{'index':None,'name':'tenant','value':'trusted'}])
        plan=self.prepare();body=plan['operations'][0]['body']
        self.assertEqual(body['subjectType'],'Resource');self.assertEqual(body['impersonatingResource'],'githubactions')
        self.assertNotIn('subjectMappingAttribute',body);self.assertNotIn('impersonationServiceUsers',body)
        self.assertEqual(self.apply(plan)['state'],'complete')
    def test_new_rpst_trust_uses_resource_configuration_without_user_fields(self):
        self.edit['capability']='jwt-rpst';settings=self.edit['settings']
        settings.update(allowImpersonation=True,impersonatingResource='githubactions',
          impersonationServiceUsers=[{'index':None,'rule':'sub eq *','value':'user-only'}],
          claimValidations=[{'index':None,'name':'tenant','value':'trusted'}],claimPropagations=['ext_tenant'])
        plan=self.prepare();body=plan['operations'][0]['body']
        self.assertEqual(body['subjectType'],'Resource');self.assertTrue(body['allowImpersonation'])
        self.assertEqual(body['impersonatingResource'],'githubactions')
        for key in ('subjectClaimName','subjectMappingAttribute','impersonationServiceUsers','idJagClients','idJagEnabled','clientClaimName','clientClaimValues'):
            self.assertNotIn(key,body)
        self.assertTrue(all(request.get_method()=='GET' for request in self.api.requests))
        self.assertEqual(self.apply(plan)['state'],'complete')

    def test_rpst_edit_preserves_existing_client_claim_restrictions_without_managing_them(self):
        self.edit['capability']='jwt-rpst';self.edit['settings'].update(allowImpersonation=True,impersonatingResource='workload')
        self.assertEqual(self.apply(self.prepare())['state'],'complete')
        saved=self.api.trusts['source']['source-new'];saved.update(clientClaimName='aud',clientClaimValues=['existing-audience'])
        self.edit['baseline']=trust_view(saved);self.payload['trustIds']={'source':'source-new'}
        self.edit['common']['description']='RPST edit';self.edit['settings'].update(clientClaimName='ignored',clientClaimValues=['ignored'])
        plan=self.prepare()
        self.assertFalse(any(op.get('path','').startswith(('clientClaimName','clientClaimValues')) for op in plan['operations'][0]['body']['Operations']))
        self.assertEqual(self.apply(plan)['state'],'complete');self.assertEqual(saved['clientClaimName'],'aud');self.assertEqual(saved['clientClaimValues'],['existing-audience'])

    def test_rpst_duplicate_omits_template_client_claim_fields(self):
        self.edit['capability']='jwt-rpst';self.edit['settings'].update(allowImpersonation=True,impersonatingResource='workload')
        self.apply(self.prepare());saved=self.api.trusts['source']['source-new'];saved.update(clientClaimName='aud',clientClaimValues=['old'])
        self.edit['baseline']=trust_view(saved);self.edit['common'].update(name='RPST duplicate',active=False)
        self.payload['templateIds']={'source':'source-new'}
        body=self.prepare()['operations'][0]['body']
        self.assertNotIn('clientClaimName',body);self.assertNotIn('clientClaimValues',body)
        self.assertEqual(body['subjectType'],'Resource');self.assertEqual(saved['clientClaimName'],'aud')

    def test_oauth_and_upst_keep_client_claim_configuration(self):
        for capability in ('jwt-oauth','jwt-upst'):
            with self.subTest(capability=capability):
                self.edit['capability']=capability
                body=self.prepare()['operations'][0]['body']
                self.assertEqual(body['clientClaimName'],'aud');self.assertEqual(body['clientClaimValues'],['partner audience'])

    def test_shared_idjag_unknown_settings_and_other_clients_survive_edit(self):
        saved=self.existing();policies=copy.deepcopy(saved['idJagClients'])
        self.edit['common']['description']='Updated description'
        plan=self.prepare();self.assertNotIn('idJagClients',[op['path'] for op in plan['operations'][0]['body']['Operations']])
        self.assertEqual(self.apply(plan)['state'],'complete')
        self.assertEqual(saved['idJagClients'],policies);self.assertEqual(saved['unmanaged'],{'retain':True})
    def test_remove_client_targets_value_and_preserves_remaining_clients(self):
        saved=self.existing();self.edit['settings']['oauthClients']=['keep','new-client']
        plan=self.prepare();operations=plan['operations'][0]['body']['Operations']
        self.assertIn({'op':'REMOVE','path':'oauthClients[value eq "remove"]'},operations)
        self.assertIn({'op':'ADD','path':'oauthClients','value':['new-client']},operations)
        self.assertEqual(self.apply(plan)['state'],'complete');self.assertEqual(saved['oauthClients'],['keep','new-client'])
    def test_readback_mismatch_is_unknown_and_is_not_retried(self):
        self.existing();self.edit['settings']['oauthClients']=['keep']
        plan=self.prepare();original=self.api.open
        def ignore_write(request,timeout):
            if request.get_method()=='PATCH':
                self.api.requests.append(request);return Response(copy.deepcopy(self.api.trusts['source']['source-new']))
            return original(request,timeout)
        with patch('backend.shared.transport.urlopen',side_effect=ignore_write):
            result=self.apply(plan);self.assertEqual(result['operations'][0]['result']['state'],'unknown')
            count=len(self.api.requests);self.apply(plan);self.assertEqual(count,len(self.api.requests))
    def test_stale_snapshots_templates_and_wrong_review_domain_are_rejected(self):
        saved=self.existing();saved['description']='External change'
        with self.assertRaises(ProviderError):self.prepare()
        self.edit['baseline']=trust_view(saved);plan=self.prepare();saved['description']='Changed again'
        with self.assertRaises(ProviderError):self.apply(plan)
    def test_resource_subject_cannot_silently_break_existing_inbound_user_mapping(self):
        self.existing();self.edit['capability']='jwt-rpst';self.edit['settings'].update(allowImpersonation=True,impersonatingResource='workload')
        with self.assertRaisesRegex(ProviderError,'subjectType'):self.prepare()
    def test_rules_preserve_unknown_fields_and_delete_by_composite_identity(self):
        saved=self.existing();saved['allowImpersonation']=True
        saved['impersonationServiceUsers']=[{'rule':'sub eq first','value':'first','future':'keep'},{'rule':'sub eq second','value':'second'}]
        self.edit['baseline']=trust_view(saved);self.edit['settings'].update(allowImpersonation=True,impersonationServiceUsers=[{'index':0,'rule':'sub eq first','value':'first'}])
        plan=self.prepare();ops=plan['operations'][0]['body']['Operations']
        self.assertIn({'op':'REMOVE','path':'impersonationServiceUsers[rule eq "sub eq second" and value eq "second"]'},ops)
        self.assertEqual(self.apply(plan)['state'],'complete');self.assertEqual(saved['impersonationServiceUsers'],[{'rule':'sub eq first','value':'first','future':'keep'}])
    def test_invalid_rules_limits_claim_pair_private_key_and_payload_are_rejected(self):
        cases=[{'clientClaimName':''},{'clockSkewSeconds':True},{'oauthClients':[]},{'allowImpersonation':'true'}]
        for changes in cases:
            candidate=jwt_edit();candidate['settings'].update(changes);self.payload['fields']['capabilityEdit']=candidate
            with self.subTest(changes=changes),self.assertRaises(ProviderError):self.prepare()
        self.payload['fields']['capabilityEdit']=jwt_edit();self.edit['verification']['publicCertificate']='PRIVATE KEY'
        with self.assertRaises(ProviderError):self.prepare()
    def test_duplicate_is_inactive_and_preserves_supported_opposite_settings(self):
        saved=self.existing();saved['ocid']='ocid1.identitypropagationtrust.original';self.edit['baseline']=trust_view(saved)
        self.payload['trustIds']={};self.payload['templateIds']={'source':'source-new'}
        with self.assertRaises(ProviderError):self.prepare()
        self.edit['common'].update(name='Copy',active=False)
        plan=self.prepare();self.assertFalse(plan['operations'][0]['body']['active'])
        self.assertTrue({'id','ocid','meta'}.isdisjoint(plan['operations'][0]['body']))
        self.assertEqual(plan['operations'][0]['body']['idJagClients'],saved['idJagClients'])
    def test_plan_and_outcomes_never_contain_admin_credentials(self):
        plan=self.prepare();result=self.apply(plan)
        self.assertNotIn(ENVS['source']['accessToken'],json.dumps([plan,result]))
    def test_optional_outbound_audience_is_preserved_and_explicitly_editable(self):
        e=edit();e['rows'][0]['outboundIdJagAud']=['https://target.example/']
        self.payload['fields']={'trustEdits':{'source':e}}
        plan=self.prepare();self.assertEqual(plan['operations'][0]['body']['idJagClients'][0]['outboundIdJagAud'],['https://target.example/'])
        self.assertEqual(self.apply(plan)['state'],'complete')

    def test_edited_first_match_rule_stays_first_and_verification_checks_order(self):
        saved=self.existing();saved['allowImpersonation']=True
        saved['impersonationServiceUsers']=[{'rule':'sub eq specific','value':'one'},{'rule':'sub eq *','value':'fallback'}]
        self.edit['baseline']=trust_view(saved)
        self.edit['settings'].update(allowImpersonation=True,impersonationServiceUsers=[{'index':0,'rule':'sub eq updated','value':'two'},{'index':1,'rule':'sub eq *','value':'fallback'}])
        plan=self.prepare();self.assertEqual(self.apply(plan)['state'],'complete')
        self.assertEqual(saved['impersonationServiceUsers'],[{'rule':'sub eq updated','value':'two'},{'rule':'sub eq *','value':'fallback'}])
        self.assertFalse(capabilities.matches(saved,{**saved,'impersonationServiceUsers':list(reversed(saved['impersonationServiceUsers']))},['impersonationServiceUsers']))
    def test_rpst_claim_rule_limits_are_checked(self):
        self.edit['capability']='jwt-rpst';self.edit['settings'].update(allowImpersonation=True,impersonatingResource='workload')
        self.edit['settings']['claimValidations']=[{'index':None,'name':str(i),'value':'x'} for i in range(6)]
        with self.assertRaises(ProviderError):self.prepare()
        self.edit['settings']['claimValidations']=[];self.edit['settings']['claimPropagations']=['bad-prefix']
        with self.assertRaises(ProviderError):self.prepare()

    def test_existing_runtime_trust_cannot_be_renamed_before_dispatch(self):
        saved=self.existing();original=copy.deepcopy(saved)
        for capability in ('jwt-oauth','jwt-upst','jwt-rpst'):
            self.edit['capability']=capability
            self.edit['common'].update(name='New JWT UPST trust',active=False,description='Changed')
            start=len(self.api.requests)
            with self.subTest(capability=capability),self.assertRaisesRegex(ProviderError,'names cannot be changed'):
                self.prepare()
            self.assertTrue(all(request.get_method()=='GET' for request in self.api.requests[start:]))
            self.assertEqual(saved,original)

    def test_active_and_description_update_excludes_unchanged_name(self):
        saved=self.existing();name=saved['name']
        self.edit['common'].update(active=False,description='Updated description')
        plan=self.prepare();operation=plan['operations'][0]
        self.assertEqual(operation['method'],'PATCH')
        self.assertEqual(operation['body']['Operations'],[
            {'op':'REPLACE','path':'active','value':False},
            {'op':'REPLACE','path':'description','value':'Updated description'}])
        self.assertEqual(self.apply(plan)['state'],'complete')
        self.assertEqual(saved['name'],name)
        self.assertFalse(saved['active'])
        self.assertEqual(saved['description'],'Updated description')

    def test_service_user_rule_reordering_preserves_bound_values_and_is_verified(self):
        saved=self.existing();saved.update(allowImpersonation=True,impersonationServiceUsers=[
            {'rule':'sub eq specific','value':'one','future':'retain'},
            {'rule':'sub eq *','value':'fallback'}])
        self.edit['baseline']=trust_view(saved)
        self.edit['settings'].update(allowImpersonation=True,impersonationServiceUsers=[
            {'index':1,'rule':'sub eq *','value':'fallback'},
            {'index':0,'rule':'sub eq specific','value':'one'}])
        expected=list(reversed(copy.deepcopy(saved['impersonationServiceUsers'])))
        plan=self.prepare()
        self.assertEqual(plan['operations'][0]['after']['impersonationServiceUsers'],expected)
        result=self.apply(plan)
        self.assertEqual(result['state'],'complete')
        self.assertEqual(saved['impersonationServiceUsers'],expected)
        self.assertEqual(result['operations'][0]['result']['writeResult']['verification']['state'],'matched')

    def test_trust_reads_include_ocid_without_sending_it_as_runtime_edit(self):
        saved=self.existing();saved['ocid']='ocid1.identitypropagationtrust.synthetic'
        loaded=self.service.read({'providerId':'oci-iam','operationId':'idjag-trust-pair',
            'environment':ENVS['source'],'kind':'trusts'})['trusts'][0]
        self.assertEqual(loaded['ocid'],saved['ocid'])
        self.edit['baseline']=loaded;self.edit['common']['description']='Edited description'
        plan=self.prepare()
        self.assertFalse(any(change['path']=='ocid' for change in plan['operations'][0]['body']['Operations']))
        self.assertEqual(self.apply(plan)['state'],'complete')
        self.assertEqual(saved['ocid'],loaded['ocid'])

    def service_rules_with_refs(self):
        saved=self.existing();saved.update(allowImpersonation=True,impersonationServiceUsers=[
            {'rule':'sub eq specific','value':'one','$ref':'https://source.example/admin/v1/Users/one','future':'keep'},
            {'rule':'sub eq *','value':'fallback','$ref':'https://source.example/admin/v1/Users/fallback'}])
        self.edit['baseline']=trust_view(saved)
        self.edit['settings'].update(allowImpersonation=True,impersonationServiceUsers=[
            {'index':index,'rule':row['rule'],'value':row['value']}
            for index,row in enumerate(saved['impersonationServiceUsers'])])
        return saved

    def test_reordering_saved_rules_never_sends_ref_and_accepts_generated_refs(self):
        saved=self.service_rules_with_refs()
        self.edit['settings']['impersonationServiceUsers'].reverse()
        plan=self.prepare();body=plan['operations'][0]['body']
        additions=[op for op in body['Operations'] if op['op']=='ADD' and op['path']=='impersonationServiceUsers']
        self.assertEqual([row['value'] for row in additions[0]['value']],['fallback','one'])
        self.assertFalse(any('$ref' in row for row in additions[0]['value']))
        self.assertEqual(additions[0]['value'][1]['future'],'keep')
        original=self.api.open
        def provider(request,timeout):
            response=original(request,timeout)
            if request.get_method()=='PATCH':
                for row in saved['impersonationServiceUsers']:
                    row['$ref']='https://source.example/admin/v1/Users/'+row['value']
            return response
        with patch('backend.shared.transport.urlopen',side_effect=provider):result=self.apply(plan)
        self.assertEqual(result['state'],'complete')
        self.assertEqual(result['operations'][0]['result']['writeResult']['verification']['state'],'matched')

    def test_unchanged_rules_with_ref_do_not_produce_rule_writes(self):
        self.service_rules_with_refs();self.edit['common']['description']='Description only'
        operations=self.prepare()['operations'][0]['body']['Operations']
        self.assertFalse(any(op['path'].startswith('impersonationServiceUsers') for op in operations))

    def test_changed_service_user_ignores_old_derived_ref_but_verifies_writable_settings(self):
        self.service_rules_with_refs();self.edit['settings']['impersonationServiceUsers'][0]['value']='replacement'
        plan=self.prepare()
        additions=[op for op in plan['operations'][0]['body']['Operations'] if op['op']=='ADD' and op['path']=='impersonationServiceUsers']
        self.assertEqual(additions[0]['value'][0]['value'],'replacement')
        self.assertNotIn('$ref',additions[0]['value'][0]);self.assertEqual(self.apply(plan)['state'],'complete')
        expected={'impersonationServiceUsers':[{'rule':'sub eq *','value':'one','future':'keep'}]}
        observed={'impersonationServiceUsers':[{'rule':'sub eq *','value':'one','$ref':'generated','future':'lost'}]}
        self.assertFalse(capabilities.matches(expected,observed,{'impersonationServiceUsers'}))

    def test_duplicate_service_user_rules_do_not_post_readonly_refs(self):
        saved=self.service_rules_with_refs()
        self.payload.update(trustIds={},templateIds={'source':saved['id']})
        self.edit['common'].update(name='Duplicate with rules',active=False)
        operation=self.prepare()['operations'][0]
        self.assertEqual(operation['method'],'POST')
        self.assertFalse(any('$ref' in row for row in operation['body']['impersonationServiceUsers']))
        self.assertEqual(operation['body']['impersonationServiceUsers'][0]['future'],'keep')
        self.assertEqual(self.apply(self.prepare())['state'],'complete')

    def test_writable_service_user_ocids_and_unknown_values_are_preserved(self):
        row={'rule':'sub eq *','value':'one','ocid':'writable-ocid','future':{'keep':True},'$ref':'readonly'}
        cleaned=capabilities.writable_service_user_rules([row])[0]
        self.assertEqual(cleaned,{key:value for key,value in row.items() if key!='$ref'})
        self.assertIn('$ref',row)
