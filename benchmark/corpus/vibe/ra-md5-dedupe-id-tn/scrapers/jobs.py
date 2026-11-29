import hashlib


def job_id(job: dict) -> str:
    url = str(job.get("job_url") or "")
    if url:
        return hashlib.md5(url.encode()).hexdigest()[:16]
    key = f"{job.get('title', '')}_{job.get('company', '')}"
    return hashlib.md5(key.encode()).hexdigest()[:16]
