class errors:
    class Error(Exception): pass
    class ProgrammingError(Error): pass
    class DataError(Error): pass
    class OperationalError(Error): pass
def connect(**kw): raise RuntimeError("stub: no real Snowflake in tests")
