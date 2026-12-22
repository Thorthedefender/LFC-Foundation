class PaymentError(RuntimeError):
    """Safe synthetic payment failure; no provider secrets or request data."""
    def __init__(self,code,message):
        self.code=code
        super().__init__(message)
