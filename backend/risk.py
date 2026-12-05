from typing import Dict, Any, List
import ast
import re


# ============================================================
# HELPERS
# ============================================================

def _safe_text(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def _syntax_valid_python(code: str) -> bool:
    """
    Checks whether generated Python code is syntactically valid.

    IMPORTANT:
    This only parses the code.
    It NEVER executes the generated code.
    """

    if not code.strip():
        return False

    try:
        ast.parse(code)
        return True
    except SyntaxError:
        return False


def _extract_imports(code: str) -> List[str]:
    """
    Extract top-level Python imports.
    """

    imports = []

    if not code.strip():
        return imports

    try:
        tree = ast.parse(code)
    except SyntaxError:
        return imports

    for node in ast.walk(tree):

        if isinstance(node, ast.Import):

            for name in node.names:
                imports.append(name.name)

        elif isinstance(node, ast.ImportFrom):

            if node.module:
                imports.append(node.module)

    return sorted(set(imports))


def _function_names(code: str) -> List[str]:
    """
    Extract function names from Python code.
    """

    if not code.strip():
        return []

    try:
        tree = ast.parse(code)
    except SyntaxError:
        return []

    return sorted({
        node.name
        for node in ast.walk(tree)
        if isinstance(
            node,
            (ast.FunctionDef, ast.AsyncFunctionDef)
        )
    })


# ============================================================
# MAIN RISK CALCULATION
# ============================================================

def calculate_fix_risk(
    error_type: str,
    suggested_fix: str,
    fixed_code: str,
    source_code: str = ""
) -> Dict[str, Any]:

    score = 20
    reasons: List[str] = []

    error_type_lower = _safe_text(
        error_type
    ).lower()

    fix_lower = _safe_text(
        suggested_fix
    ).lower()

    fixed_code_lower = _safe_text(
        fixed_code
    ).lower()

    source_code = _safe_text(
        source_code
    )

    fixed_code = _safe_text(
        fixed_code
    )

    # ========================================================
    # 1. Invalid generated Python
    # ========================================================

    if fixed_code and (
        source_code
        or "python" in error_type_lower
    ):

        if not _syntax_valid_python(
            fixed_code
        ):

            score += 45

            reasons.append(
                "The proposed Python fix contains "
                "invalid syntax and requires manual review."
            )

    # ========================================================
    # 2. Error type
    # ========================================================

    if error_type_lower in {
        "syntaxerror",
        "typeerror",
        "nameerror",
        "attributeerror",
        "indexerror",
        "keyerror",
        "valueerror",
        "zerodivisionerror"
    }:

        score += 5

        reasons.append(
            "The error is commonly associated with "
            "localized code changes."
        )

    elif error_type_lower in {
        "databaseerror",
        "connectionerror",
        "memoryerror",
        "timeout"
    }:

        score += 20

        reasons.append(
            "The error may involve external resources "
            "or infrastructure."
        )

    elif error_type_lower in {
        "securityerror",
        "permissionerror"
    }:

        score += 25

        reasons.append(
            "The fix may affect security or "
            "permission-sensitive behavior."
        )

    # ========================================================
    # 3. Empty or unchanged fix
    # ========================================================

    if source_code and fixed_code:

        if fixed_code.strip() == source_code.strip():

            reasons.append(
                "The proposed code is unchanged from "
                "the original source."
            )

        else:

            score += 0

    elif not fixed_code:

        score += 30

        reasons.append(
            "No corrected source code was produced."
        )

    # ========================================================
    # 4. Large code modification
    # ========================================================

    if source_code and fixed_code:

        old_lines = len(
            source_code.splitlines()
        )

        new_lines = len(
            fixed_code.splitlines()
        )

        difference = abs(
            new_lines - old_lines
        )

        if difference > 30:

            score += 25

            reasons.append(
                "The proposed fix changes a relatively "
                "large amount of code."
            )

        elif difference > 10:

            score += 15

            reasons.append(
                "The proposed fix modifies multiple "
                "lines and should be reviewed."
            )

        elif difference > 5:

            score += 8

            reasons.append(
                "The proposed fix introduces several "
                "line changes."
            )

    # ========================================================
    # 5. Structural function changes
    # ========================================================

    if source_code and fixed_code:

        old_functions = set(
            _function_names(source_code)
        )

        new_functions = set(
            _function_names(fixed_code)
        )

        removed_functions = (
            old_functions - new_functions
        )

        added_functions = (
            new_functions - old_functions
        )

        if removed_functions:

            score += 20

            reasons.append(
                "The proposed fix removes one or more "
                "existing functions."
            )

        if len(added_functions) > 3:

            score += 15

            reasons.append(
                "The proposed fix introduces multiple "
                "new functions."
            )

    # ========================================================
    # 6. Dangerous operations
    # ========================================================

    dangerous_patterns = [

        (
            r"\bos\.remove\s*\(",
            "filesystem deletion"
        ),

        (
            r"\bos\.unlink\s*\(",
            "filesystem deletion"
        ),

        (
            r"\bshutil\.rmtree\s*\(",
            "recursive filesystem deletion"
        ),

        (
            r"\bsubprocess\.",
            "system command execution"
        ),

        (
            r"\bos\.system\s*\(",
            "system command execution"
        ),

        (
            r"\beval\s*\(",
            "dynamic code evaluation"
        ),

        (
            r"\bexec\s*\(",
            "dynamic code execution"
        ),

        (
            r"\bsudo\b",
            "privileged command"
        ),

        (
            r"\bchmod\b",
            "permission modification"
        ),

        (
            r"\bchown\b",
            "ownership modification"
        ),

        (
            r"\bDROP\s+TABLE\b",
            "database destruction"
        ),

        (
            r"\bTRUNCATE\s+TABLE\b",
            "database data deletion"
        ),

        (
            r"\bDELETE\s+FROM\b",
            "database data deletion"
        )
    ]

    detected_dangerous = set()

    for pattern, description in dangerous_patterns:

        if re.search(
            pattern,
            fixed_code,
            flags=re.IGNORECASE
        ) or re.search(
            pattern,
            fix_lower,
            flags=re.IGNORECASE
        ):

            detected_dangerous.add(
                description
            )

    for description in sorted(
        detected_dangerous
    ):

        score += 25

        reasons.append(
            f"Potentially sensitive operation "
            f"detected: {description}."
        )

    # ========================================================
    # 7. Dependency / import changes
    # ========================================================

    if source_code and fixed_code:

        old_imports = set(
            _extract_imports(source_code)
        )

        new_imports = set(
            _extract_imports(fixed_code)
        )

        added_imports = (
            new_imports - old_imports
        )

        removed_imports = (
            old_imports - new_imports
        )

        if added_imports:

            score += 10

            reasons.append(
                "The proposed fix introduces new "
                "Python imports."
            )

        if removed_imports:

            score += 8

            reasons.append(
                "The proposed fix removes existing "
                "Python imports."
            )

    # ========================================================
    # 8. Explicit dependency modification
    # ========================================================

    dependency_patterns = [
        "pip install",
        "requirements.txt",
        "package.json",
        "npm install",
        "poetry add",
        "conda install"
    ]

    for keyword in dependency_patterns:

        if (
            keyword in fix_lower
            or keyword in fixed_code_lower
        ):

            score += 15

            reasons.append(
                f"Dependency modification detected: "
                f"{keyword}."
            )

    # ========================================================
    # 9. Network / external execution
    # ========================================================

    network_patterns = [
        "requests.",
        "httpx.",
        "urllib.",
        "socket.",
        "webbrowser.",
        "curl ",
        "wget "
    ]

    network_detected = False

    for keyword in network_patterns:

        if (
            keyword in fix_lower
            or keyword in fixed_code_lower
        ):

            network_detected = True
            break

    if network_detected:

        score += 10

        reasons.append(
            "The proposed fix introduces or modifies "
            "network-related behavior."
        )

    # ========================================================
    # 10. Exception handling changes
    # ========================================================

    if source_code and fixed_code:

        old_try_count = len(
            re.findall(
                r"\btry\s*:",
                source_code
            )
        )

        new_try_count = len(
            re.findall(
                r"\btry\s*:",
                fixed_code
            )
        )

        old_except_count = len(
            re.findall(
                r"\bexcept\b",
                source_code
            )
        )

        new_except_count = len(
            re.findall(
                r"\bexcept\b",
                fixed_code
            )
        )

        if new_try_count > old_try_count:

            score += 3

            reasons.append(
                "The proposed fix introduces additional "
                "exception handling."
            )

        if new_except_count > old_except_count:

            score += 3

            reasons.append(
                "The proposed fix adds exception handling "
                "that should be reviewed for intended behavior."
            )

    # ========================================================
    # 11. Very broad exception handling
    # ========================================================

    broad_exception_patterns = [
        r"except\s*:",
        r"except\s+Exception\s*:"
    ]

    for pattern in broad_exception_patterns:

        if re.search(
            pattern,
            fixed_code
        ):

            score += 10

            reasons.append(
                "The proposed fix uses broad exception "
                "handling that may hide unexpected failures."
            )

    # ========================================================
    # 12. Behavior-changing signals
    # ========================================================

    behavior_change_patterns = [

        "return 0",
        "return none",
        "return false",
        "return true",
        "raise ",
        "pass",
        "break",
        "continue"
    ]

    behavior_changes = []

    for keyword in behavior_change_patterns:

        if keyword in fixed_code_lower:

            if keyword not in source_code.lower():

                behavior_changes.append(
                    keyword
                )

    if behavior_changes:

        score += min(
            15,
            len(behavior_changes) * 5
        )

        reasons.append(
            "The proposed fix introduces behavior-changing "
            "control-flow or return statements."
        )

    # ========================================================
    # 13. Clamp score
    # ========================================================

    score = max(
        0,
        min(
            100,
            score
        )
    )

    # ========================================================
    # 14. Risk level
    # ========================================================

    if score < 35:

        level = "LOW"

    elif score < 65:

        level = "MEDIUM"

    else:

        level = "HIGH"

    # ========================================================
    # 15. Default explanation
    # ========================================================

    if not reasons:

        reasons.append(
            "No major risk indicators were detected."
        )

    return {
        "fix_risk_score": score,
        "risk_level": level,
        "risk_reasons": reasons
    }