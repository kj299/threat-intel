import logging
import os

from .base import CredentialNotFoundError, clean_credential

logger = logging.getLogger(__name__)


class EnvCredentialProvider:
    """Dev-only credential provider that reads from environment variables.

    Maps (adapter_name, key) to an env var named {ADAPTER_NAME}_{KEY} (uppercased).
    Example: ("qfeeds", "api_key") -> QFEEDS_API_KEY.

    Logs a warning at startup. For a long-running deployment prefer
    VaultCredentialProvider -- environment variables are visible in process
    listings and container inspection output. The report path's `prefetch` job
    uses this provider on purpose: its keys come from GitHub secrets into a
    short-lived job that runs a fixed script, not an agent.
    """

    def __init__(self) -> None:
        logger.warning(
            "EnvCredentialProvider is active. Credentials are read from environment "
            "variables, which are visible to anything that can inspect this process. "
            "For a long-running deployment use VaultCredentialProvider (VAULT_ADDR)."
        )

    def get(self, adapter_name: str, key: str) -> str:
        env_var = f"{adapter_name.upper()}_{key.upper()}"
        value = os.environ.get(env_var)
        # Empty counts as absent. An unset GitHub Actions secret interpolates to
        # the EMPTY STRING, not to nothing, so a workflow that wires up every
        # feed credential hands every unconfigured adapter a `""` to
        # authenticate with. The feed then rejects it and the adapter reports
        # HTTPStatusError -- an upstream, RETRYABLE failure -- when the truth is
        # a missing credential, which is a config failure and not retryable.
        #
        # Measured, not theorised: the first prefetch run (2026-09-06) spent 94
        # seconds retrying nine feeds that simply had no key, and its coverage
        # ledger would have told the reader those feeds had upstream errors.
        # Misreporting *why* a source is unverified is the kind of quiet
        # dishonesty the whole ledger exists to prevent.
        # A whitespace-only value is a paste error and produces the same
        # misleading HTTPStatusError.
        if not value or not value.strip():
            raise CredentialNotFoundError(
                f"Credential not found. Expected environment variable {env_var!r} "
                f"to be set. Set it with: export {env_var}=<your-key>"
            )
        # White space AROUND the value is removed, and a value that still holds
        # a line break or another unsendable character is refused (see
        # `clean_credential`). White space INSIDE it is kept: a real credential
        # may contain spaces (ANY.RUN's is the full `API-Key <token>` header).
        return clean_credential(value, f"environment variable {env_var!r}")
