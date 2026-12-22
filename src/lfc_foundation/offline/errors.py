class OfflineError(RuntimeError):
    def __init__(self,code,message):
        self.code=code
        super().__init__(message)


class SyncUnavailable(OfflineError):
    def __init__(self):
        super().__init__("SYNC_UNAVAILABLE","Provider did not return an authoritative result.")
