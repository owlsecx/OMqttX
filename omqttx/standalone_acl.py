from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

from .acl_analyser import audit_acl_text
from .path_helpers import Ctx, check_config_perms, read_text

# ═══════════════════════════════════════════════════════════════
# STANDALONE ACL FILE
# ═══════════════════════════════════════════════════════════════


def audit_acl_standalone(ctx: Ctx, path: Path) -> Dict[str, Any]:
    disp = ctx.display(path)
    ff, st = audit_acl_text(read_text(path), disp, None)
    ff.extend(check_config_perms(path, disp, False))
    st["role"] = "ACL file"
    return {"findings": ff, "summary": st}
