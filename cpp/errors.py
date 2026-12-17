class Repo41Error(Exception):pass
class ChainIntegrityError(Repo41Error):pass
class RollbackDetected(Repo41Error):pass
class ReplayDetected(Repo41Error):pass
class QuarantineError(Repo41Error):pass
class IdentityError(Repo41Error):pass
