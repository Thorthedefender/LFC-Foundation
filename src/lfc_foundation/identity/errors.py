"""Safe identity diagnostics; never serialize tokens or subject values."""
class IdentityError(RuntimeError):
    def __init__(self,code,message):
        self.code=code
        super().__init__(message)

    def as_dict(self):
        return {"code":self.code,"message":str(self)}
