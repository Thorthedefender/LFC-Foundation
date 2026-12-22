"""Stable, safe framework failure; no adapter exception details."""
class FrameworkError(RuntimeError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)

    def as_dict(self):
        return {"code": self.code, "message": str(self)}
