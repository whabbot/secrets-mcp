from importlib.metadata import version, PackageNotFoundError

try:
    __version__ = version("secrets-mcp")
except PackageNotFoundError:
    __version__ = "0.0.0.dev0"
