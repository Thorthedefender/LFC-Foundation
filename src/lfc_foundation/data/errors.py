"""Safe persistence errors, no database filenames or SQL/parameter contents."""
class DataError(RuntimeError):
    def __init__(self,code,message):
        self.code=code
        super().__init__(message)
