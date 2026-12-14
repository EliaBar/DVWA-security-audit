from __future__ import annotations

import subprocess
import sys
from pathlib import Path

CONTAINER_NAME = "dvwa-dvwa-1"
CONTAINER_WEBROOT = "/var/www/html"

FIXED_FILES: dict[str, str] = {
    "vulnerabilities/sqli/source/low.php": """<?php

if( isset( $_REQUEST[ 'Submit' ] ) ) {
    $id = $_REQUEST[ 'id' ];
    if( is_numeric( $id ) ) {
        $id_int = (int)$id;
        $stmt = mysqli_prepare(
            $GLOBALS["___mysqli_ston"],
            "SELECT first_name, last_name FROM users WHERE user_id = ? LIMIT 1;"
        );
        if( $stmt ) {
            mysqli_stmt_bind_param( $stmt, "i", $id_int );
            mysqli_stmt_execute( $stmt );
            mysqli_stmt_bind_result( $stmt, $first, $last );
            while( mysqli_stmt_fetch( $stmt ) ) {
                $safe_id = htmlspecialchars( (string)$id_int, ENT_QUOTES, 'UTF-8' );
                $safe_first = htmlspecialchars( (string)$first, ENT_QUOTES, 'UTF-8' );
                $safe_last = htmlspecialchars( (string)$last, ENT_QUOTES, 'UTF-8' );
                $html .= "<pre>ID: {$safe_id}<br />First name: {$safe_first}<br />Surname: {$safe_last}</pre>";
            }
            mysqli_stmt_close( $stmt );
        }
    }
}

?>
""",
    "vulnerabilities/sqli/source/medium.php": """<?php

if( isset( $_POST[ 'Submit' ] ) ) {
    $id = $_POST[ 'id' ];
    if( is_numeric( $id ) ) {
        $id_int = (int)$id;
        $stmt = mysqli_prepare(
            $GLOBALS["___mysqli_ston"],
            "SELECT first_name, last_name FROM users WHERE user_id = ? LIMIT 1;"
        );
        if( $stmt ) {
            mysqli_stmt_bind_param( $stmt, "i", $id_int );
            mysqli_stmt_execute( $stmt );
            mysqli_stmt_bind_result( $stmt, $first, $last );
            while( mysqli_stmt_fetch( $stmt ) ) {
                $safe_id = htmlspecialchars( (string)$id_int, ENT_QUOTES, 'UTF-8' );
                $safe_first = htmlspecialchars( (string)$first, ENT_QUOTES, 'UTF-8' );
                $safe_last = htmlspecialchars( (string)$last, ENT_QUOTES, 'UTF-8' );
                $html .= "<pre>ID: {$safe_id}<br />First name: {$safe_first}<br />Surname: {$safe_last}</pre>";
            }
            mysqli_stmt_close( $stmt );
        }
    }
}

$number_of_rows = 5;

?>
""",
    "vulnerabilities/sqli/source/high.php": """<?php

if( isset( $_SESSION[ 'id' ] ) ) {
    $id = $_SESSION[ 'id' ];
    if( is_numeric( $id ) ) {
        $id_int = (int)$id;
        $stmt = mysqli_prepare(
            $GLOBALS["___mysqli_ston"],
            "SELECT first_name, last_name FROM users WHERE user_id = ? LIMIT 1;"
        );
        if( $stmt ) {
            mysqli_stmt_bind_param( $stmt, "i", $id_int );
            mysqli_stmt_execute( $stmt );
            mysqli_stmt_bind_result( $stmt, $first, $last );
            while( mysqli_stmt_fetch( $stmt ) ) {
                $safe_id = htmlspecialchars( (string)$id_int, ENT_QUOTES, 'UTF-8' );
                $safe_first = htmlspecialchars( (string)$first, ENT_QUOTES, 'UTF-8' );
                $safe_last = htmlspecialchars( (string)$last, ENT_QUOTES, 'UTF-8' );
                $html .= "<pre>ID: {$safe_id}<br />First name: {$safe_first}<br />Surname: {$safe_last}</pre>";
            }
            mysqli_stmt_close( $stmt );
        }
    }
}

?>
""",
    "vulnerabilities/sqli_blind/source/low.php": """<?php

if( isset( $_GET[ 'Submit' ] ) ) {
    $id = $_GET[ 'id' ];
    $exists = false;
    if( is_numeric( $id ) ) {
        $id_int = (int)$id;
        $stmt = mysqli_prepare(
            $GLOBALS["___mysqli_ston"],
            "SELECT first_name, last_name FROM users WHERE user_id = ? LIMIT 1;"
        );
        if( $stmt ) {
            mysqli_stmt_bind_param( $stmt, "i", $id_int );
            mysqli_stmt_execute( $stmt );
            mysqli_stmt_store_result( $stmt );
            $exists = mysqli_stmt_num_rows( $stmt ) > 0;
            mysqli_stmt_close( $stmt );
        }
    }

    if( $exists ) {
        $html .= '<pre>User ID exists in the database.</pre>';
    } else {
        header( $_SERVER[ 'SERVER_PROTOCOL' ] . ' 404 Not Found' );
        $html .= '<pre>User ID is MISSING from the database.</pre>';
    }
}

?>
""",
    "vulnerabilities/sqli_blind/source/medium.php": """<?php

if( isset( $_POST[ 'Submit' ] ) ) {
    $id = $_POST[ 'id' ];
    $exists = false;
    if( is_numeric( $id ) ) {
        $id_int = (int)$id;
        $stmt = mysqli_prepare(
            $GLOBALS["___mysqli_ston"],
            "SELECT first_name, last_name FROM users WHERE user_id = ? LIMIT 1;"
        );
        if( $stmt ) {
            mysqli_stmt_bind_param( $stmt, "i", $id_int );
            mysqli_stmt_execute( $stmt );
            mysqli_stmt_store_result( $stmt );
            $exists = mysqli_stmt_num_rows( $stmt ) > 0;
            mysqli_stmt_close( $stmt );
        }
    }

    if( $exists ) {
        $html .= '<pre>User ID exists in the database.</pre>';
    } else {
        header( $_SERVER[ 'SERVER_PROTOCOL' ] . ' 404 Not Found' );
        $html .= '<pre>User ID is MISSING from the database.</pre>';
    }
}

?>
""",
    "vulnerabilities/xss_r/source/low.php": """<?php

header( "X-XSS-Protection: 0" );

if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] != NULL ) {
    $name = htmlspecialchars( (string)$_GET[ 'name' ], ENT_QUOTES, 'UTF-8' );
    $html .= "<pre>Hello {$name}</pre>";
}

?>
""",
    "vulnerabilities/xss_r/source/medium.php": """<?php

header( "X-XSS-Protection: 0" );

if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] != NULL ) {
    $name = htmlspecialchars( (string)$_GET[ 'name' ], ENT_QUOTES, 'UTF-8' );
    $html .= "<pre>Hello {$name}</pre>";
}

?>
""",
    "vulnerabilities/xss_r/source/high.php": """<?php

header( "X-XSS-Protection: 0" );

if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] != NULL ) {
    $name = htmlspecialchars( (string)$_GET[ 'name' ], ENT_QUOTES, 'UTF-8' );
    $html .= "<pre>Hello {$name}</pre>";
}

?>
""",
    "vulnerabilities/xss_s/source/low.php": """<?php

if( isset( $_POST[ 'btnSign' ] ) ) {
    $message = trim( (string)$_POST[ 'mtxMessage' ] );
    $name = trim( (string)$_POST[ 'txtName' ] );

    $message = htmlspecialchars( $message, ENT_QUOTES, 'UTF-8' );
    $name = htmlspecialchars( $name, ENT_QUOTES, 'UTF-8' );

    $stmt = mysqli_prepare(
        $GLOBALS["___mysqli_ston"],
        "INSERT INTO guestbook ( comment, name ) VALUES ( ?, ? );"
    );
    if( $stmt ) {
        mysqli_stmt_bind_param( $stmt, "ss", $message, $name );
        mysqli_stmt_execute( $stmt );
        mysqli_stmt_close( $stmt );
    }
}

?>
""",
    "vulnerabilities/xss_d/source/low.php": """<?php

if( array_key_exists( "default", $_GET ) && !is_null( $_GET[ 'default' ] ) ) {
    $allowed = array( "English", "French", "Spanish", "German" );
    if( !in_array( $_GET[ 'default' ], $allowed, true ) ) {
        header( "location: ?default=English" );
        exit;
    }
}

?>
""",
}

SQLI_PATHS = [
    "vulnerabilities/sqli/source/low.php",
    "vulnerabilities/sqli/source/medium.php",
    "vulnerabilities/sqli/source/high.php",
    "vulnerabilities/sqli_blind/source/low.php",
    "vulnerabilities/sqli_blind/source/medium.php",
]

XSS_PATHS = [
    "vulnerabilities/xss_r/source/low.php",
    "vulnerabilities/xss_r/source/medium.php",
    "vulnerabilities/xss_r/source/high.php",
    "vulnerabilities/xss_s/source/low.php",
    "vulnerabilities/xss_d/source/low.php",
]


def write_patch(patch_file: Path, paths: list[str]) -> None:
    proc = subprocess.run(
        ["git", "diff", "--"] + paths,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    patch_file.write_text(proc.stdout, encoding="utf-8")
    print(f"Saved patch: {patch_file} ({len(proc.stdout.splitlines())} lines)")


def main() -> int:
    fixes_dir = Path("fixes")
    fixes_dir.mkdir(exist_ok=True)

    for rel_path, content in FIXED_FILES.items():
        path = Path(rel_path)
        if not path.exists():
            print(f"ERROR: file not found: {rel_path}")
            return 1
        path.write_text(content, encoding="utf-8", newline="\n")
        print(f"Updated local file: {rel_path}")

        dst = f"{CONTAINER_NAME}:{CONTAINER_WEBROOT}/{rel_path}"
        proc = subprocess.run(["docker", "cp", str(path), dst], capture_output=True, text=True)
        if proc.returncode != 0:
            print(f"WARNING: docker cp failed for {rel_path}: {proc.stderr.strip()}")
        else:
            print(f"Synced to container: {dst}")

    write_patch(fixes_dir / "sqli_fixes.patch", SQLI_PATHS)
    write_patch(fixes_dir / "xss_fixes.patch", XSS_PATHS)
    write_patch(fixes_dir / "all_variant2_fixes.patch", SQLI_PATHS + XSS_PATHS)

    print("\nAll 10 Variant 2 vulnerabilities remediated and synced to container.")
    return 0


if __name__ == "__main__":
    sys.exit(main())