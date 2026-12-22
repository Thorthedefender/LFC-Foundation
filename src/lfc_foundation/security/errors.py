"""Privacy-safe security integration error."""
class SecurityError(RuntimeError):
    def __init__(self,code,message):
        self.code=code
        super().__init__(message)
