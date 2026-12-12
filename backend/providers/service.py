"""Server-retained, expiring plans with preflight checks and per-domain outcomes."""
from copy import deepcopy
from threading import Lock
from time import time
from uuid import uuid4
from backend.providers.client import environment
from backend.providers.errors import ProviderError
from backend.providers.registry import discover, get_adapter

class ProviderService:
    def __init__(self):
        self.plans = {}
        self.lock = Lock()

    def descriptors(self):
        return [adapter.descriptor for adapter in discover().values()]

    def adapter(self, payload):
        if not isinstance(payload, dict):
            raise ProviderError("A JSON object is required.")
        if not isinstance(payload.get("providerId"),str) or not isinstance(payload.get("operationId"),str):
            raise ProviderError("Choose a provider and operation.")
        adapter = get_adapter(payload.get("providerId"))
        if payload.get("operationId") not in {operation["id"] for operation in adapter.descriptor["operations"]}:
            raise ProviderError("Unsupported provider operation.")
        return adapter

    def mode(self,payload):
        mode=payload.get("mode","both")
        if mode not in ("both","source","target"):
            raise ProviderError("Choose paired, Source-only or Target-only setup.")
        return mode

    def environments(self,payload):
        mode=self.mode(payload)
        required={"source","target"} if mode=="both" else {mode}
        incoming=payload.get("environments")
        if not isinstance(incoming,dict) or set(incoming)!=required:
            raise ProviderError("Provide administrative connections for the selected setup mode.")
        envs={role:environment(value) for role,value in incoming.items()}
        if mode=="both" and envs["source"]["domainUrl"]==envs["target"]["domainUrl"]:
            raise ProviderError("Choose distinct Source and Target domains.")
        return envs

    def read(self,payload):
        adapter=self.adapter(payload)
        return adapter.read(environment(payload.get("environment")),payload.get("kind"))

    def prepare(self, payload):
        adapter, envs = self.adapter(payload), self.environments(payload)
        mode=self.mode(payload)
        creating=payload["operationId"]=="service-user-create"
        if creating != (isinstance(payload.get("fields"),dict) and "serviceUserCreate" in payload["fields"]):
            raise ProviderError("Choose the matching service-user or trust operation.")
        selections = payload.get("trustIds",{})
        if not isinstance(selections,dict) or set(selections)-{"source","target"} or any(not isinstance(value,str) for value in selections.values()):
            raise ProviderError("Invalid trust selections.")
        templates=payload.get("templateIds",{})
        if not isinstance(templates,dict) or set(templates)-{"source","target"} or any(not isinstance(value,str) for value in templates.values()):
            raise ProviderError("Invalid duplicate trust selections.")
        fields, operations = adapter.prepare(envs,payload.get("fields"),selections,mode=mode,templates=templates)
        plan = {"id":str(uuid4()),"providerId":adapter.descriptor["id"],"operationId":payload["operationId"],
                "expiresAt":time()+900,"state":"prepared","mode":mode,"fields":fields,"operations":operations,
                "validationNotice":"Outbound scopes and resources are Source allow-lists, not checked against the Target catalog. Target independently enforces access-token scopes; no permissions are granted by this plan." if mode!="target" else "Inbound trust binds clients and validates the Source signature and subject; Target access-token permissions remain independently configured.",
                "domains":{role:env["domainUrl"] for role,env in envs.items()},"lock":Lock()}
        if any("direction" in operation for operation in operations):
            plan["validationNotice"]="Only the selected direction and shared settings are applied. Existing inactive settings are preserved. Shared issuer, active-state or client-list changes can affect other uses; outbound allow-lists do not grant Target permissions."
        if any(operation.get("capability") for operation in operations):
            plan["validationNotice"]="Only the selected capability and common fields are updated. Shared issuer, keys, client lists, subject mapping and impersonation can affect every use of this trust. Impersonation is explicit; no users, resources or clients are created."
        if any(operation["method"]=="DELETE" for operation in operations):
            plan["validationNotice"]="Delete the entire selected trust, including all inbound, outbound and other uses. This cannot be undone here. Referenced resources are not force-deleted."
        if creating:
            plan["validationNotice"]="Creates one non-interactive service user. No group memberships, permissions or trust changes are applied. Identity Domain Administrator is required."
        if any(operation["method"]=="PUT" for operation in operations):
            plan["validationNotice"]+=" ID-JAG updates use PUT with the complete reviewed writable trust configuration. Unedited settings are retained from a fresh full read; server-managed fields are excluded."
        with self.lock:
            self.plans = {key:value for key,value in self.plans.items() if value["expiresAt"] > time() or value["state"] == "applying"}
            if len(self.plans) >= 50:
                raise ProviderError("Too many prepared plans. Wait for earlier plans to expire.",429)
            self.plans[plan["id"]] = plan
        return self.public(plan)

    def public(self, plan):
        # The browser never supplies the authoritative request, destination or version.
        return deepcopy({key:value for key,value in plan.items() if key not in {"lock","fields","domains","operations"}} | {
            "operations":[{key:value for key,value in operation.items() if key not in {"fingerprint","etag","_put"}}
                          for operation in plan["operations"]]})

    def apply(self, payload):
        adapter = self.adapter(payload)
        if set(payload) - {"providerId","operationId","environments","planId","mode"}:
            raise ProviderError("Apply accepts only the reviewed plan ID and administrative connections.")
        if not isinstance(payload.get("planId"),str) or not 1 <= len(payload["planId"]) <= 80:
            raise ProviderError("A reviewed plan ID is required.")
        with self.lock:
            plan = self.plans.get(payload.get("planId"))
        if not plan or plan["expiresAt"] <= time():
            raise ProviderError("Plan expired or is unavailable. Read and prepare again.",409)
        envs=self.environments(payload)
        if plan["mode"]!=self.mode(payload):
            raise ProviderError("The reviewed setup mode changed. Prepare again.",409)
        if plan["providerId"] != payload["providerId"] or plan["operationId"] != payload["operationId"] or plan["domains"] != {role:env["domainUrl"] for role,env in envs.items()}:
            raise ProviderError("Administrative domains do not match the reviewed plan.",409)
        if not plan["lock"].acquire(blocking=False):
            raise ProviderError("This plan is already being applied.",409)
        try:
            if plan["state"] in ("complete","partial","failed"):
                return self.public(plan)
            if plan["state"] != "prepared":
                raise ProviderError("Prepare a new plan before applying.",409)
            # Recheck selected trusts/templates before the first write; catalog reads are optional UI assistance.
            try:
                for operation in plan["operations"]:
                    adapter.preflight(envs[operation["role"]],operation)
            except ProviderError:
                plan["state"] = "stale"
                raise
            plan["state"] = "applying"
            for operation in plan["operations"]:
                try:
                    role=operation["role"]
                    operation["result"] = adapter.apply(envs[role],operation,plan["id"])
                except ProviderError as error:
                    operation["result"] = {"state":"unknown" if error.uncertain else "failed",**error.public()}
                    # Leave later operations untouched; there is no cross-domain transaction.
                    break
            results = [op.get("result",{}).get("state","not_started") for op in plan["operations"]]
            plan["state"] = "complete" if all(value in ("applied","unchanged") for value in results) else (
                "partial" if any(value in ("applied","unchanged") for value in results) else "failed")
            return self.public(plan)
        finally:
            plan["lock"].release()
