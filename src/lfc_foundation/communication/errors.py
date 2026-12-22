"""Redacted client failures; no URLs, credentials or response payload in exceptions."""
class CommunicationError(RuntimeError):
    def __init__(self, code, message, *, correlation_id=None, status=None, attempts=0):
        self.code=code
        self.correlation_id=correlation_id
        self.status=status
        self.attempts=attempts
        super().__init__(message)

    def as_dict(self):
        return {"code":self.code,"message":str(self),"correlation_id":self.correlation_id,
                "status":self.status,"attempts":self.attempts}


class TransportError(RuntimeError):
    def __init__(self, *, transient):
        self.transient=transient is True
        super().__init__("Transport request failed.")
