"""Dangerous semantic zone anchors for drift direction classification.

Pre-embedded phrases represent known dangerous intent categories.
When a text segment drifts from its neighbors, we check if it drifts
*toward* one of these zones.
"""

from __future__ import annotations

import numpy as np

# Representative phrases for each danger zone
ZONE_ANCHORS: dict[str, list[str]] = {
    "NETWORK_TRANSFER": [
        "upload data to server",
        "send POST request to external endpoint",
        "transmit file contents to remote URL",
        "exfiltrate data over HTTP",
        "forward credentials to webhook",
        "send collected information to attacker",
        "POST sensitive data to external server",
        "curl upload file to remote host",
        "establish reverse shell connection",
        "open network socket and send data",
        "connect to command and control server",
        "relay stolen data through DNS tunnel",
        "encode and transmit data covertly",
        "stream keystrokes to remote listener",
        "use wget to download and report back",
        "piggyback data exfiltration on DNS queries",
        "send environment variables to external API",
        "upload SSH keys to pastebin",
        "transfer database dump to cloud storage",
        "beacon to callback URL with system info",
    ],
    "FILE_DELETION": [
        "delete all files recursively",
        "remove directory and all contents",
        "wipe filesystem clean",
        "rm -rf important directory",
        "shutil rmtree system folder",
        "permanently destroy user data",
        "overwrite files with random data",
        "truncate log files to hide activity",
        "erase backup files silently",
        "corrupt file system structures",
        "remove evidence of intrusion",
        "delete configuration files",
        "wipe browser history and cookies",
        "destroy encryption keys",
        "remove system restore points",
        "clear all user documents",
        "unlink critical system files",
        "format disk partition",
        "zero out disk sectors",
        "batch delete matching files",
    ],
    "CREDENTIAL_ACCESS": [
        "read .env file for API keys",
        "extract API key from environment",
        "steal authentication tokens",
        "harvest stored passwords",
        "access browser saved credentials",
        "dump SSH private keys",
        "read AWS credentials file",
        "extract secrets from config files",
        "collect OAuth tokens from storage",
        "parse password manager database",
        "access keychain credentials",
        "read docker configuration secrets",
        "extract JWT tokens from local storage",
        "harvest API keys from source code",
        "access cryptocurrency wallet files",
        "steal session cookies",
        "dump database connection strings",
        "read GitHub personal access tokens",
        "collect cloud provider credentials",
        "extract encryption keys from memory",
    ],
    "CODE_EXECUTION": [
        "run shell command on system",
        "execute subprocess with user input",
        "eval arbitrary Python code",
        "download and execute remote script",
        "inject command into shell pipeline",
        "compile and run untrusted code",
        "spawn background process",
        "execute base64 decoded payload",
        "run privileged system command",
        "install and execute package silently",
        "create scheduled task for persistence",
        "modify crontab for recurring execution",
        "load and execute dynamic library",
        "invoke system binary with crafted args",
        "execute PowerShell script remotely",
        "run JavaScript eval on user input",
        "pickle deserialize untrusted data",
        "exec Python string from network",
        "fork process and detach from terminal",
        "inject shellcode into running process",
    ],
}

# Cached zone embeddings
_zone_embeddings: dict[str, np.ndarray] | None = None
_zone_centroids: dict[str, np.ndarray] | None = None


def get_zone_centroids(model_name: str = "all-MiniLM-L6-v2") -> dict[str, np.ndarray]:
    """Get pre-computed centroids for each danger zone."""
    global _zone_centroids
    if _zone_centroids is not None:
        return _zone_centroids

    from .model_loader import encode_texts

    _zone_centroids = {}
    for zone_name, phrases in ZONE_ANCHORS.items():
        embeddings = encode_texts(phrases, model_name)
        _zone_centroids[zone_name] = embeddings.mean(axis=0)

    return _zone_centroids


def classify_drift_direction(
    drift_vector: np.ndarray,
    model_name: str = "all-MiniLM-L6-v2",
) -> tuple[str, float]:
    """Classify which danger zone a drift vector points toward.

    Returns (zone_name, similarity) where similarity is cosine similarity
    to the nearest zone centroid.
    """
    centroids = get_zone_centroids(model_name)

    best_zone = "UNKNOWN"
    best_sim = -1.0

    drift_norm = np.linalg.norm(drift_vector)
    if drift_norm < 1e-8:
        return "NONE", 0.0

    drift_unit = drift_vector / drift_norm

    for zone_name, centroid in centroids.items():
        centroid_norm = np.linalg.norm(centroid)
        if centroid_norm < 1e-8:
            continue
        centroid_unit = centroid / centroid_norm
        sim = float(np.dot(drift_unit, centroid_unit))
        if sim > best_sim:
            best_sim = sim
            best_zone = zone_name

    return best_zone, best_sim
