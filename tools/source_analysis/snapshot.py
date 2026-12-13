"""Source snapshot identity for unified analysis core Phase 1."""
from __future__ import annotations
import hashlib, posixpath, unicodedata
from dataclasses import dataclass, asdict
from pathlib import Path

class SnapshotError(ValueError):
    pass

@dataclass(frozen=True)
class SourceFile:
    path: str
    sha256: str
    byte_count: int
    line_count: int
    git_blob_id: str | None = None

@dataclass(frozen=True)
class SourceSnapshot:
    snapshot_id: str
    candidate_revision: str | None
    git_tree_id: str | None
    git_object_hash_algorithm: str | None
    working_tree_state: str
    files: tuple[SourceFile, ...]
    contents: tuple[bytes, ...]
    def to_dict(self):
        d=asdict(self); d.pop('contents'); return d

def _normalize(path: str) -> str:
    raw=unicodedata.normalize('NFC', path.replace('\\','/'))
    p=posixpath.normpath(raw)
    if p in ('.','') or p.startswith('/') or p=='..' or p.startswith('../'):
        raise SnapshotError(f'unsafe path: {path}')
    return p

def create_snapshot(root: str|Path, paths: list[str], *, candidate_revision=None, git_tree_id=None, git_object_hash_algorithm=None, working_tree_state='external', expected_sha256: dict[str,str]|None=None, git_blob_ids: dict[str,str]|None=None) -> SourceSnapshot:
    root=Path(root)
    if root.is_symlink():
        raise SnapshotError('snapshot root symlink not allowed')
    normalized=[_normalize(p) for p in paths]
    if len(normalized)!=len(set(normalized)):
        raise SnapshotError('duplicate denominator path')
    folded=[p.casefold() for p in normalized]
    if len(folded)!=len(set(folded)):
        raise SnapshotError('path normalization collision')
    files=[]; contents=[]
    for rel in normalized:
        full=root/rel
        cursor=root
        for part in Path(rel).parts:
            cursor=cursor/part
            if cursor.is_symlink():
                raise SnapshotError(f'symlink not allowed: {rel}')
        if not full.is_file():
            raise SnapshotError(f'missing regular file: {rel}')
        data=full.read_bytes()
        digest=hashlib.sha256(data).hexdigest()
        if candidate_revision:
            if not git_tree_id or not git_object_hash_algorithm:
                raise SnapshotError('candidate snapshot requires Git tree ID and object-hash algorithm')
            supplied_blob=(git_blob_ids or {}).get(rel)
            if not supplied_blob:
                raise SnapshotError(f'candidate snapshot requires Git blob ID: {rel}')
            if git_object_hash_algorithm=='sha1':
                computed_blob=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
            elif git_object_hash_algorithm=='sha256':
                computed_blob=hashlib.sha256(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
            else:
                raise SnapshotError(f'unsupported Git object-hash algorithm: {git_object_hash_algorithm}')
            if supplied_blob!=computed_blob:
                raise SnapshotError(f'Git blob ID mismatch: {rel}')
        if expected_sha256 and rel in expected_sha256 and expected_sha256[rel]!=digest:
            raise SnapshotError(f'hash mismatch: {rel}')
        files.append(SourceFile(rel,digest,len(data),len(data.decode('utf-8').splitlines()),(git_blob_ids or {}).get(rel)))
        contents.append(data)
    if candidate_revision and working_tree_state!='clean':
        raise SnapshotError('candidate snapshot requires clean working tree state')
    identity='|'.join([candidate_revision or 'external',git_tree_id or '',working_tree_state]+[f'{f.path}:{f.sha256}' for f in files])
    sid=hashlib.sha256(identity.encode()).hexdigest()
    return SourceSnapshot(sid,candidate_revision,git_tree_id,git_object_hash_algorithm,working_tree_state,tuple(files),tuple(contents))


def create_snapshot_from_bytes(contents_by_path: dict[str,bytes], *, candidate_revision=None, git_tree_id=None, git_object_hash_algorithm=None, working_tree_state='external', expected_sha256: dict[str,str]|None=None, git_blob_ids: dict[str,str]|None=None) -> SourceSnapshot:
    normalized=[_normalize(p) for p in contents_by_path]
    if len(normalized)!=len(set(normalized)): raise SnapshotError('duplicate denominator path')
    folded=[p.casefold() for p in normalized]
    if len(folded)!=len(set(folded)): raise SnapshotError('path normalization collision')
    files=[];contents=[]
    for rel in normalized:
        data=contents_by_path[rel];digest=hashlib.sha256(data).hexdigest()
        if candidate_revision:
            if not git_tree_id or not git_object_hash_algorithm: raise SnapshotError('candidate snapshot requires Git tree ID and object-hash algorithm')
            supplied_blob=(git_blob_ids or {}).get(rel)
            if not supplied_blob: raise SnapshotError(f'candidate snapshot requires Git blob ID: {rel}')
            if git_object_hash_algorithm=='sha1': computed_blob=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
            elif git_object_hash_algorithm=='sha256': computed_blob=hashlib.sha256(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
            else: raise SnapshotError(f'unsupported Git object-hash algorithm: {git_object_hash_algorithm}')
            if supplied_blob!=computed_blob: raise SnapshotError(f'Git blob ID mismatch: {rel}')
        if expected_sha256 and rel in expected_sha256 and expected_sha256[rel]!=digest: raise SnapshotError(f'hash mismatch: {rel}')
        files.append(SourceFile(rel,digest,len(data),len(data.decode('utf-8').splitlines()),(git_blob_ids or {}).get(rel)));contents.append(data)
    if candidate_revision and working_tree_state!='clean': raise SnapshotError('candidate snapshot requires clean working tree state')
    identity='|'.join([candidate_revision or 'external',git_tree_id or '',working_tree_state]+[f'{f.path}:{f.sha256}' for f in files])
    return SourceSnapshot(hashlib.sha256(identity.encode()).hexdigest(),candidate_revision,git_tree_id,git_object_hash_algorithm,working_tree_state,tuple(files),tuple(contents))
