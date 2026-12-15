"""Safe administrative errors; credentials and provider bodies never enter messages."""
class ProviderError(Exception):
    def __init__(self, message, status=400, *, provider_status=None, request_id=None, uncertain=False, write_result=None):
        super().__init__(message)
        self.status = status
        self.provider_status = provider_status
        self.request_id = request_id
        self.uncertain = uncertain
        self.write_result = write_result

    def public(self):
        return {key: value for key, value in {
            "error": str(self), "providerStatus": self.provider_status,
            "requestId": self.request_id, "uncertain": self.uncertain,
            "writeResult": self.write_result,
        }.items() if value is not None}
