<?php
/**
 * Plugin Name: Backdoor Scanner
 * Description: Flags common WordPress backdoors.
 * Version: 0.1.0
 * Author: Aaron Smith
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'admin_menu', 'bs_add_admin_page' );

add_action( 'admin_post_bs_clear_cron', 'bs_handle_clear_cron' );

add_action( 'admin_post_bs_quarantine', 'bs_handle_quarantine' );

add_action( 'admin_post_bs_restore', 'bs_handle_restore' );

add_action( 'admin_post_bs_remove_admin', 'bs_handle_remove_admin' );

function bs_add_admin_page() {
    add_management_page(
        'Backdoor Scanner',   // Text in the browser tab
        'Backdoor Scanner',   // Text in the Tools menu
        'manage_options',     // Only admins can see it
        'backdoor-scanner',   // The page slug in the URL
        'bs_render_page'      // The function that prints the page
    );
}

// Who may use the scanner. On multisite the files are shared by every site, so only network admins can.
function bs_can_manage() {
    return current_user_can( 'manage_options' ) && ( ! is_multisite() || is_super_admin() );
}

// esc_html() returns nothing for text with broken characters, which would hide a file with a bad name.
// This drops the broken characters first.
function bs_esc( $text ) {
    return esc_html( wp_check_invalid_utf8( (string) $text, true ) );
}

// Remembers folders and files the scan couldn't look at, so the page can list them.
function bs_skipped( $path = null, $why = '' ) {
    static $list = array();
    if ( null !== $path ) {
        $list[ $path ] = $why;
    }
    return $list;
}

// Remembers which files got a Quarantine button. Only those can be quarantined.
function bs_flagged( $file = null ) {
    static $list = array();
    if ( null !== $file ) {
        $list[] = md5( $file );
    }
    return $list;
}

// Every user who can control the site, read straight from the database.
// get_users() alone misses custom roles, and malware can filter its results to hide an account.
function bs_get_admins() {
    global $wpdb;

    $powers = array( 'manage_options', 'install_plugins', 'edit_plugins', 'edit_themes', 'promote_users' );
    $strong = array();
    foreach ( wp_roles()->roles as $slug => $role ) {
        foreach ( $powers as $power ) {
            if ( ! empty( $role['capabilities'][ $power ] ) ) {
                $strong[ $slug ] = true;
            }
        }
    }

    $rows = $wpdb->get_results(
        $wpdb->prepare(
            "SELECT u.ID, u.user_login, u.user_email, u.user_registered, m.meta_value AS caps
            FROM {$wpdb->users} u
            LEFT JOIN {$wpdb->usermeta} m ON m.user_id = u.ID AND m.meta_key = %s
            ORDER BY u.ID",
            $wpdb->get_blog_prefix() . 'capabilities'
        )
    );

    $supers = is_multisite() ? get_super_admins() : array();
    $admins = array();
    foreach ( $rows as $row ) {
        $caps  = maybe_unserialize( $row->caps );
        $caps  = is_array( $caps ) ? array_filter( $caps ) : array();
        $super = in_array( $row->user_login, $supers, true );

        // A user's list holds role names, and sometimes single permissions too.
        if ( ! $super && ! array_intersect_key( $caps, $strong ) && ! array_intersect_key( $caps, array_flip( $powers ) ) ) {
            continue;
        }
        $row->ID    = (int) $row->ID;
        $row->roles = implode( ', ', array_keys( $caps ) ) . ( $super ? ' (network admin)' : '' );
        $admins[]   = $row;
    }

    // Ask WordPress for the same users. Any it leaves out are being hidden by some code.
    $visible = array();
    if ( $admins ) {
        $visible = array_map( 'intval', get_users( array( 'include' => wp_list_pluck( $admins, 'ID' ), 'fields' => 'ID', 'blog_id' => 0 ) ) );
    }
    foreach ( $admins as $admin ) {
        $admin->hidden = ! in_array( $admin->ID, $visible, true );
    }
    return $admins;
}

function bs_render_page() {
    if ( ! bs_can_manage() ) {
        wp_die( 'You are not allowed to do this.' );
    }

    echo '<div class="wrap">';
    echo '<h1>Backdoor Scanner</h1>';
    $notice_key = 'bs_notice_' . get_current_user_id();
    $notice     = get_transient( $notice_key );
    if ( $notice ) {
        delete_transient( $notice_key );
        echo '<div class="notice notice-success"><p>' . bs_esc( $notice ) . '</p></div>';
    }
    echo '<h2>Admin users</h2>';
    echo '<table class="widefat striped">';
    echo '<thead><tr><th>Username</th><th>Email</th><th>Registered</th><th>Role</th><th>Action</th></tr></thead>';
    echo '<tbody>';

    foreach ( bs_get_admins() as $admin ) {
        echo '<tr>';
        echo '<td>' . bs_esc( $admin->user_login ) . '</td>';
        echo '<td>' . bs_esc( $admin->user_email ) . '</td>';
        echo '<td>' . bs_esc( $admin->user_registered ) . '</td>';
        echo '<td>' . bs_esc( $admin->roles ) . ( $admin->hidden ? '<br><strong>Hidden from the Users page</strong>' : '' ) . '</td>';
        if ( get_current_user_id() === $admin->ID ) {
            echo '<td><em>You</em></td>';
        } else {
            echo '<td>' . bs_action_button( 'bs_remove_admin', array( 'user_id' => $admin->ID ), 'Remove', 'Delete the admin ' . $admin->user_login . '? Their posts will be moved to you.' ) . '</td>';
        }
        echo '</tr>';
    }

    echo '</tbody></table>';
    bs_render_cron_section();
    bs_render_file_section();
    bs_render_core_section();
    bs_render_plugin_section();
    bs_render_spam_section();
    bs_render_skipped_section();
    echo '</div>';

    set_transient( 'bs_flagged_' . get_current_user_id(), bs_flagged(), 12 * HOUR_IN_SECONDS );
}

// Anything the scan couldn't read. Without this, a skipped folder would look like a clean one.
function bs_render_skipped_section() {
    if ( ! bs_skipped() ) {
        return;
    }
    echo '<h2>Not checked</h2>';
    echo '<p>The scanner could not look inside these. Check them by hand.</p>';
    echo '<ul class="ul-disc">';
    foreach ( bs_skipped() as $path => $why ) {
        echo '<li><code>' . bs_esc( $path ) . '</code> ' . esc_html( $why ) . '</li>';
    }
    echo '</ul>';
}

function bs_render_cron_section() {
    $crons = _get_cron_array();
    if ( ! $crons ) {
        $crons = array();
    }

    echo '<h2>Scheduled tasks (cron)</h2>';
    echo '<table class="widefat striped">';
    echo '<thead><tr><th>Hook</th><th>Next run</th><th>Repeats</th><th>Runs</th><th>Action</th></tr></thead>';
    echo '<tbody>';

    foreach ( $crons as $timestamp => $hooks ) {
        foreach ( $hooks as $hook => $events ) {
            foreach ( $events as $event ) {
                $repeats = $event['schedule'] ? $event['schedule'] : 'Once';

                echo '<tr>';
                echo '<td>' . bs_esc( $hook ) . '</td>';
                echo '<td>' . esc_html( wp_date( 'Y-m-d H:i', $timestamp ) ) . '</td>';
                echo '<td>' . esc_html( $repeats ) . '</td>';

                $runs = '<em>Nothing attached</em>';
                $callbacks = bs_get_hook_callbacks( $hook );
                if ( $callbacks ) {
                    $runs = '';
                    foreach ( $callbacks as $cb ) {
                        $runs .= esc_html( $cb['name'] ) . '<br><code>' . esc_html( $cb['file'] ) . '</code><br>';
                    }
                }
                echo '<td>' . $runs . '</td>';
                echo '<td>' . bs_action_button( 'bs_clear_cron', array( 'hook' => rawurlencode( $hook ) ), 'Remove', 'Remove every scheduled run of ' . $hook . '?' ) . '</td>';

                echo '</tr>';
            }
        }
    }

    echo '</tbody></table>';
}

function bs_get_hook_callbacks( $hook ) {
    global $wp_filter;

    $found = array();

    if ( empty( $wp_filter[ $hook ] ) ) {
        return $found;
    }

    foreach ( $wp_filter[ $hook ]->callbacks as $priority => $callbacks ) {
        foreach ( $callbacks as $callback ) {
            $function = $callback['function'];

            try {
                if ( is_array( $function ) ) {
                    $reflection = new ReflectionMethod( $function[0], $function[1] );
                    $class      = is_object( $function[0] ) ? get_class( $function[0] ) : $function[0];
                    $name       = $class . '::' . $function[1];
                } elseif ( is_object( $function ) && ! $function instanceof Closure ) {
                    $reflection = new ReflectionMethod( $function, '__invoke' );
                    $name       = get_class( $function ) . '::__invoke';
                } else {
                    $reflection = new ReflectionFunction( $function );
                    $name       = is_string( $function ) ? $function : 'Anonymous function';
                }
                // Functions built into PHP have no file.
                $file = $reflection->getFileName() ? bs_relative_path( $reflection->getFileName() ) : 'Built into PHP';
            } catch ( Throwable $e ) {
                $name = 'Unknown';
                $file = 'Unknown';
            }

            $found[] = array(
                'name' => $name,
                'file' => $file,
            );
        }
    }

    return $found;
}

function bs_render_file_section() {
    $uploads = wp_upload_dir();
    $places  = array( $uploads['basedir'], get_theme_root(), WPMU_PLUGIN_DIR, WP_PLUGIN_DIR, WP_CONTENT_DIR . '/' . bs_quarantine_folder() );

    $results = array_merge(
        bs_scan_files( $uploads['basedir'], true ),  // true = flag every PHP file in uploads
        bs_scan_files( get_theme_root(), false ),
        bs_scan_files( WPMU_PLUGIN_DIR, false ),
        bs_scan_files( WP_CONTENT_DIR, false, $places )  // The rest of wp-content. Plugins have their own section.
    );

    // Skip files that are already listed for their code.
    $listed = wp_list_pluck( $results, 'file' );
    foreach ( bs_loose_files() as $row ) {
        if ( ! in_array( $row['file'], $listed, true ) ) {
            $results[] = $row;
        }
    }

    // wp-config.php can sit one folder above WordPress.
    foreach ( array( ABSPATH . 'wp-config.php', dirname( ABSPATH ) . '/wp-config.php' ) as $config ) {
        if ( @is_file( $config ) ) {
            $results = array_merge( $results, bs_scan_file( $config ) );
            break;
        }
    }

    echo '<h2>Suspicious code</h2>';
    echo '<p>Checks uploads, themes, must-use plugins, wp-config.php and the rest of wp-content. Any PHP file in uploads is flagged, since uploads should only hold media. Every must-use plugin is listed, since they run on each page and are easy to miss.</p>';

    if ( ! $results ) {
        echo '<p>Nothing found.</p>';
        return;
    }

    echo '<table class="widefat striped">';
    echo '<thead>';
    echo '<tr>';
    echo '<th>File</th>';
    echo '<th>Line</th>';
    echo '<th>Found</th>';
    echo '<th>Code</th>';
    echo '<th>Action</th>';
    echo '</tr>';
    echo '</thead>';
    echo '<tbody>';

    $uploads_rel = bs_relative_path( $uploads['basedir'] ) . '/';
    $mu_rel      = bs_relative_path( WPMU_PLUGIN_DIR ) . '/';
    $theme_rel   = bs_relative_path( get_theme_root() ) . '/';
    $shown       = array();

    foreach ( $results as $row ) {
        $action = '';

        if ( 0 === strpos( $row['file'], $uploads_rel ) || 0 === strpos( $row['file'], $mu_rel ) ) {
            if ( ! isset( $shown[ $row['file'] ] ) ) {
                $shown[ $row['file'] ] = true;   // one button per file, even if it has several bad lines
                $action = bs_quarantine_button( $row['file'] );
            }
        } elseif ( 0 === strpos( $row['file'], $theme_rel ) ) {
            $action = '<em>Reinstall the theme</em>';
        } else {
            $action = '<em>Check by hand</em>';
        }

        echo '<tr>';
        echo '<td><code>' . bs_esc( $row['file'] ) . '</code></td>';
        echo '<td>' . esc_html( $row['line'] ) . '</td>';
        echo '<td>' . bs_esc( $row['match'] ) . '</td>';
        echo '<td><code>' . bs_esc( $row['code'] ) . '</code></td>';
        echo '<td>' . $action . '</td>';
        echo '</tr>';
    }

    echo '</tbody></table>';
}

// Must-use plugins, and PHP files sitting directly in wp-content. Both can run on every page, so list them all.
function bs_loose_files() {
    $found    = array();
    $dropins  = array( 'advanced-cache.php', 'db.php', 'db-error.php', 'fatal-error-handler.php', 'install.php', 'maintenance.php', 'object-cache.php', 'php-error.php', 'sunrise.php' );
    $official = bs_core_checksums();

    foreach ( array( WPMU_PLUGIN_DIR, WP_CONTENT_DIR ) as $dir ) {
        foreach ( bs_list_files( $dir, false ) as $path ) {
            if ( ! bs_is_php_name( $path ) || bs_is_silence( $path, $official ) ) {
                continue;
            }
            $name = basename( $path );
            if ( WPMU_PLUGIN_DIR === $dir ) {
                $why = 'Must-use plugin';
            } else {
                $why = in_array( $name, $dropins, true ) ? 'Drop-in, usually added by a cache plugin' : 'PHP file that WordPress did not put here';
            }
            $found[] = array( 'file' => bs_relative_path( $path ), 'line' => '-', 'match' => $why, 'code' => '' );
        }
    }
    return $found;
}

// True for a file that is exactly what WordPress ships, or the usual index.php with only a comment in it.
function bs_is_silence( $path, $official ) {
    $relative = bs_relative_path( $path );
    if ( isset( $official[ $relative ] ) && md5_file( $path ) === $official[ $relative ] ) {
        return true;
    }
    return 'index.php' === basename( $path ) && filesize( $path ) < 100
        && preg_match( '/^<\?php\s*(\/\/[^\n?]*)?\s*(\?>)?\s*$/', (string) file_get_contents( $path ) );
}

// Is this a name a server might run as PHP? $anywhere also catches names like photo.php.jpg.
function bs_is_php_name( $path, $anywhere = false ) {
    $end = $anywhere ? '(\.|$)' : '$';
    return (bool) preg_match( '/\.(php\d?|pht|phtml|phar|phps|inc)' . $end . '/i', basename( $path ) );
}

// Every file in a folder. Folders in $skip are left out. Ones that can't be read are noted, not fatal.
function bs_list_files( $dir, $deep = true, $skip = array() ) {
    $files = array();
    $queue = array( $dir );

    while ( $queue ) {
        $folder = array_pop( $queue );
        if ( ! is_dir( $folder ) ) {
            continue;
        }
        $names = @scandir( $folder );
        if ( false === $names ) {
            bs_skipped( bs_relative_path( $folder ), '(no permission to read this folder)' );
            continue;
        }
        foreach ( $names as $name ) {
            $path = $folder . '/' . $name;
            if ( '.' === $name || '..' === $name || in_array( $path, $skip, true ) ) {
                continue;
            }
            if ( ! is_dir( $path ) ) {
                if ( is_file( $path ) ) {
                    $files[] = $path;
                }
            } elseif ( $deep && is_link( $path ) ) {
                bs_skipped( bs_relative_path( $path ), '(link to another folder)' ); // Following links could loop forever.
            } elseif ( $deep ) {
                $queue[] = $path;
            }
        }
    }
    return $files;
}

function bs_scan_files( $dir, $flag_all_php, $skip = array() ) {
    $found = array();

    foreach ( bs_list_files( $dir, true, $skip ) as $path ) {
        if ( in_array( strtolower( basename( $path ) ), array( '.htaccess', '.user.ini', 'php.ini' ), true ) ) {
            $found = array_merge( $found, bs_scan_server_file( $path ) );
            continue;
        }
        if ( ! bs_is_php_name( $path, $flag_all_php ) ) {
            continue;
        }

        $hits = bs_scan_file( $path );
        if ( $flag_all_php && ! $hits ) {
            $hits[] = array(
                'file'  => bs_relative_path( $path ),
                'line'  => '-',
                'match' => 'PHP file in uploads',
                'code'  => '',
            );
        }
        $found = array_merge( $found, $hits );
    }

    return $found;
}

// Server settings that make other files run as PHP, or load a PHP file on every request.
function bs_scan_server_file( $path ) {
    $found = array();
    $lines = is_readable( $path ) ? file( $path, FILE_IGNORE_NEW_LINES ) : false;
    if ( false === $lines ) {
        bs_skipped( bs_relative_path( $path ), '(no permission to read this file)' );
        return $found;
    }
    $checks = array(
        '/^\s*(AddType|AddHandler|SetHandler|ForceType)\b.*(php|cgi)/i'    => 'Makes other files run as code',
        '/^[^#;]*auto_(prepend|append)_file["\']?[\s=]+(?!["\']?(none|""|\'\')?["\']?\s*$)/i' => 'Loads a PHP file on every request',
    );
    foreach ( $lines as $i => $line ) {
        foreach ( $checks as $pattern => $why ) {
            if ( preg_match( $pattern, $line ) ) {
                $found[] = array( 'file' => bs_relative_path( $path ), 'line' => $i + 1, 'match' => $why, 'code' => substr( trim( $line ), 0, 120 ) );
            }
        }
    }
    return $found;
}

// Looks for code attackers use in one PHP file. Returns one row per line.
function bs_scan_file( $path ) {
    $relative = bs_relative_path( $path );

    if ( ! is_readable( $path ) ) {
        bs_skipped( $relative, '(no permission to read this file)' );
        return array();
    }
    if ( filesize( $path ) > 2 * MB_IN_BYTES ) {
        return array( array( 'file' => $relative, 'line' => '-', 'match' => 'Too large to scan (over 2 MB)', 'code' => '' ) );
    }

    $code = (string) file_get_contents( $path );
    $hits = bs_find_bad_code( $code ); // Line number => what was found.
    if ( ! $hits ) {
        return array();
    }

    $lines = preg_split( '/\r\n|\r|\n/', $code );
    $found = array();
    ksort( $hits );
    foreach ( $hits as $number => $matches ) {
        $found[] = array(
            'file'  => $relative,
            'line'  => $number,
            'match' => implode( ', ', array_unique( $matches ) ),
            'code'  => substr( trim( $lines[ $number - 1 ] ?? '' ), 0, 120 ),  // Malware is often one huge line, so cut it short
        );
    }
    return $found;
}

function bs_find_bad_code( $code ) {
    // Function names attackers use to hide or run code.
    $names = array( 'eval', 'assert', 'create_function', 'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'shell_exec', 'system', 'passthru', 'exec', 'popen', 'proc_open', 'pcntl_exec' );
    $input = array( '$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_SERVER', '$_FILES' );
    $regex = '/\b(' . implode( '|', $names ) . ')\b/i';
    $media = '/(\.(txt|ico|jpe?g|png|gif|webp|svg|log|css|js|dat|tmp|bak|zip|pdf)|^\/tmp\/.*)$/i';

    // Reading a file piece by piece is slow, so only do it when one of the words is in there at all.
    if ( ! preg_match( $regex, $code ) && ! preg_match( '/`|\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)|\b(include|require)(_once)?\b[^;]*(\.(txt|ico|jpe?g|png|gif|webp|svg|log|css|js|dat|tmp|bak|zip|pdf)|\/tmp\/)/i', $code ) ) {
        return array();
    }

    $hits = array();

    // PHP's own tokenizer splits code into words and symbols, so comments, line breaks and text can't fool it.
    $tokens = array();
    $line   = 1;
    $is_php = false;
    foreach ( function_exists( 'token_get_all' ) ? token_get_all( $code ) : array() as $token ) {
        if ( is_array( $token ) ) {
            $line = $token[2];
            if ( T_INLINE_HTML === $token[0] ) {
                continue;
            }
            $is_php = true;
            if ( T_WHITESPACE === $token[0] || T_COMMENT === $token[0] || T_DOC_COMMENT === $token[0] ) {
                $line += substr_count( $token[1], "\n" );
                continue;
            }
            $tokens[] = array( $token[0], $token[1], $line );
            $line    += substr_count( $token[1], "\n" );
        } else {
            $tokens[] = array( 0, $token, $line );
        }
    }

    // No PHP found, for example short tags this server doesn't read. Fall back to a plain text search.
    if ( ! $is_php ) {
        foreach ( preg_split( '/\r\n|\r|\n/', $code ) as $i => $text ) {
            if ( preg_match_all( '/\b(' . implode( '|', $names ) . ')\s*\(/i', $text, $m ) ) {
                $hits[ $i + 1 ] = array_map( function ( $name ) { return strtolower( $name ) . '()'; }, $m[1] );
            }
        }
        return $hits;
    }

    // Does the group that opens at $i hold data sent by a visitor?
    $has_input = function ( $i ) use ( $tokens, $input ) {
        $depth = 0;
        for ( $n = count( $tokens ); $i < $n; $i++ ) {
            if ( '(' === $tokens[ $i ][1] ) {
                $depth++;
            } elseif ( ')' === $tokens[ $i ][1] && 0 === --$depth ) {
                return false;
            } elseif ( in_array( $tokens[ $i ][1], $input, true ) ) {
                return true;
            }
        }
        return false;
    };

    $in_backticks = false;
    foreach ( $tokens as $i => $token ) {
        list( $type, $text, $number ) = $token;
        $before = $tokens[ $i - 1 ][1] ?? '';
        $after  = $tokens[ $i + 1 ][1] ?? '';

        if ( 0 === $type && '`' === $text ) {
            $in_backticks = ! $in_backticks;
            if ( $in_backticks ) {
                $hits[ $number ][] = 'shell command in backticks';
            }
            continue;
        }

        if ( in_array( $type, array( T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE ), true ) ) {
            for ( $j = $i + 1; isset( $tokens[ $j ] ) && ';' !== $tokens[ $j ][1] && T_CLOSE_TAG !== $tokens[ $j ][0]; $j++ ) {
                if ( T_CONSTANT_ENCAPSED_STRING === $tokens[ $j ][0] && preg_match( $media, trim( $tokens[ $j ][1], '\'"' ) ) ) {
                    $hits[ $number ][] = 'loads a file that is not PHP';
                } elseif ( in_array( $tokens[ $j ][1], array( '$_GET', '$_POST', '$_REQUEST', '$_COOKIE' ), true ) ) {
                    $hits[ $number ][] = 'loads a file named by the visitor';
                }
            }
            continue;
        }

        if ( '(' !== $after ) {
            continue;
        }

        $name = strtolower( ltrim( $text, '\\' ) );
        if ( in_array( $name, $names, true ) && T_CONSTANT_ENCAPSED_STRING !== $type ) {
            // $db->exec( and "function system(" are someone's own functions, not PHP's.
            if ( ! in_array( strtolower( $before ), array( '->', '?->', '::', 'function', 'new' ), true ) ) {
                $hits[ $number ][] = $name . '()';
            }
        } elseif ( in_array( $name, array( 'call_user_func', 'call_user_func_array' ), true ) && $has_input( $i + 1 ) ) {
            $hits[ $number ][] = $name . '() with visitor data';
        } elseif ( T_VARIABLE === $type && '->' !== $before && '::' !== $before && 'function' !== $before && $has_input( $i + 1 ) ) {
            $hits[ $number ][] = 'function name in a variable, with visitor data';
        } elseif ( ']' === $text ) {
            // Walk back to the start of $_GET['x']( ... ).
            for ( $j = $i, $depth = 0; $j >= 0; $j-- ) {
                $depth += ( ']' === $tokens[ $j ][1] ) - ( '[' === $tokens[ $j ][1] );
                if ( 0 === $depth && '[' !== $tokens[ $j ][1] ) {
                    break;
                }
            }
            if ( $j >= 0 && in_array( $tokens[ $j ][1], $input, true ) ) {
                $hits[ $number ][] = 'runs a function named by the visitor';
            }
        }
    }

    return $hits;
}

// The official md5 list for this WordPress version. Falls back to en_US if the site's language has none.
function bs_core_checksums() {
    global $wp_version;

    static $saved = null; // The page needs this list more than once.
    if ( $saved ) {
        return $saved;
    }

    // get_core_checksums() lives in an admin file that isn't always loaded.
    require_once ABSPATH . 'wp-admin/includes/update.php';

    $checksums = get_core_checksums( $wp_version, get_locale() );
    if ( ! $checksums && 'en_US' !== get_locale() ) {
        $checksums = get_core_checksums( $wp_version, 'en_US' );
    }
    $saved = $checksums;
    return $checksums;
}

function bs_render_core_section() {
    global $wp_version;

    $checksums = bs_core_checksums();

    echo '<h2>Core files</h2>';

    if ( ! $checksums ) {
        echo '<p>Could not get the checksum list from WordPress.org for version ' . esc_html( $wp_version ) . '.</p>';
        return;
    }

    echo '<p>Compares WordPress core files with the official list for version ' . esc_html( $wp_version ) . '.</p>';

    $results = array();

    // 1. Changed or missing core files.
    foreach ( $checksums as $file => $md5 ) {
        if ( 0 === strpos( $file, 'wp-content/' ) ) {
            continue; // Themes and plugins are meant to change.
        }

        $path = ABSPATH . $file;

        if ( ! file_exists( $path ) ) {
            $results[] = array( 'file' => $file, 'problem' => 'Missing' );
        } elseif ( md5_file( $path ) !== $md5 ) {
            $results[] = array( 'file' => $file, 'problem' => 'Changed' );
        }
    }

    // 2. Extra files hiding in wp-admin and wp-includes.
    foreach ( array( 'wp-admin', 'wp-includes' ) as $folder ) {
        foreach ( bs_list_files( ABSPATH . $folder ) as $path ) {
            $relative = bs_relative_path( $path );
            if ( ! isset( $checksums[ $relative ] ) ) {
                $results[] = array( 'file' => $relative, 'problem' => 'Not part of WordPress' );
            }
        }
    }

    // 3. Extra files and folders next to wp-config.php, hidden ones included.
    foreach ( bs_list_files( untrailingslashit( ABSPATH ), false ) as $path ) {
        $relative = basename( $path );
        if ( in_array( strtolower( $relative ), array( '.user.ini', 'php.ini' ), true ) ) {
            foreach ( bs_scan_server_file( $path ) as $row ) {
                $results[] = array( 'file' => $relative, 'problem' => $row['match'] . ' (line ' . $row['line'] . ')' );
            }
        } elseif ( bs_is_php_name( $path ) && 'wp-config.php' !== $relative && ! isset( $checksums[ $relative ] ) ) {
            $results[] = array( 'file' => $relative, 'problem' => 'Not part of WordPress' );
        }
    }

    $content = realpath( WP_CONTENT_DIR );
    foreach ( (array) @scandir( ABSPATH ) as $name ) {
        $path = ABSPATH . $name;
        if ( in_array( $name, array( '.', '..', 'wp-admin', 'wp-includes' ), true ) || ! is_dir( $path ) || realpath( $path ) === $content ) {
            continue;
        }
        if ( is_link( $path ) ) {
            bs_skipped( $name, '(link to another folder)' );
            continue;
        }
        $php = count( array_filter( bs_list_files( $path ), 'bs_is_php_name' ) );
        if ( $php ) {
            $results[] = array( 'file' => $name . '/', 'problem' => 'Extra folder with ' . $php . ' PHP file(s), check it by hand' );
        }
        foreach ( bs_scan_files( $path, false ) as $row ) {
            $results[] = array( 'file' => $row['file'], 'problem' => 'Suspicious code on line ' . $row['line'] . ': ' . $row['match'] );
        }
    }

    if ( ! $results ) {
        echo '<p>All core files match.</p>';
        return;
    }

    echo '<table class="widefat striped">';
    echo '<thead><tr><th>File</th><th>Problem</th><th>Action</th></tr></thead>';
    echo '<tbody>';

    foreach ( $results as $row ) {
        echo '<tr>';
        echo '<td><code>' . bs_esc( $row['file'] ) . '</code></td>';
        echo '<td>' . bs_esc( $row['problem'] ) . '</td>';
        echo '<td>' . bs_row_action( $row, 'core' ) . '</td>';
        echo '</tr>';
    }

    echo '</tbody></table>';
}

// Turns /wordpress/wp-includes/x.php into wp-includes/x.php.
// Only strips ABSPATH from the start. str_replace would also cut it out of the middle of a path.
function bs_relative_path( $path ) {
    if ( 0 === strpos( $path, ABSPATH ) ) {
        return substr( $path, strlen( ABSPATH ) );
    }
    return $path;
}

// The official file list for a plugin version, or an empty array if there isn't one. Good answers are kept for a day.
function bs_plugin_checksums( $slug, $version, $fresh = false ) {
    $key   = 'bs_sums_' . md5( $slug . '|' . $version );
    $files = $fresh ? false : get_transient( $key );
    if ( is_array( $files ) && $files ) {
        return $files;
    }

    $response = wp_remote_get( 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json' );
    if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ) {
        return array();
    }
    $data = json_decode( wp_remote_retrieve_body( $response ), true );
    if ( empty( $data['files'] ) || ! is_array( $data['files'] ) ) {
        return array();
    }
    set_transient( $key, $data['files'], DAY_IN_SECONDS );
    return $data['files'];
}

function bs_render_plugin_section() {
    require_once ABSPATH . 'wp-admin/includes/plugin.php';

    echo '<h2>Plugins</h2>';
    echo '<p>Compares each plugin with its official file list on WordPress.org. Plugins that are not on WordPress.org are checked for suspicious code instead.</p>';

    $own        = dirname( plugin_basename( __FILE__ ) );
    $plugins    = get_plugins();
    $results    = array();
    $unverified = array();
    $folders    = array();

    foreach ( $plugins as $plugin_file => $plugin ) {
        $slug = dirname( $plugin_file );

        // Single-file plugins like hello.php have no folder. They're checked further down.
        if ( '.' === $slug || isset( $folders[ $slug ] ) ) {
            continue;
        }
        $folders[ $slug ] = true;
        $dir              = WP_PLUGIN_DIR . '/' . $slug;

        // This scanner isn't on WordPress.org. It only has one PHP file, so list any others.
        if ( $own === $slug ) {
            foreach ( bs_list_files( $dir ) as $path ) {
                $demo = $dir . '/demo/uploads/test.php' === $path && '45694a4e61ddd25ed6fa0cb1b3ca109a' === md5_file( $path );
                if ( bs_is_php_name( $path, true ) && basename( __FILE__ ) !== substr( $path, strlen( $dir ) + 1 ) && ! $demo ) {
                    $results[] = array( 'file' => bs_relative_path( $path ), 'problem' => 'Not part of this plugin' );
                }
            }
            continue;
        }

        $files = bs_plugin_checksums( $slug, $plugin['Version'] );

        if ( ! $files ) {
            // Not on WordPress.org (or that version isn't), so fall back to the pattern scan.
            $unverified[] = $plugin['Name'] . ' ' . $plugin['Version'];
            foreach ( bs_scan_files( $dir, false ) as $row ) {
                $results[] = array( 'file' => $row['file'], 'problem' => 'Suspicious code on line ' . $row['line'] . ': ' . $row['match'] );
            }
            continue;
        }

        // Changed or missing files.
        foreach ( $files as $file => $hashes ) {
            $path = $dir . '/' . $file;
            if ( ! file_exists( $path ) ) {
                $results[] = array( 'file' => bs_relative_path( $path ), 'problem' => 'Missing' );
            } elseif ( ! in_array( md5_file( $path ), (array) $hashes['md5'], true ) ) {
                $results[] = array( 'file' => bs_relative_path( $path ), 'problem' => 'Changed' );
            }
        }

        // Extra files that could run, or make others run, and aren't in the official list.
        foreach ( bs_list_files( $dir ) as $path ) {
            $relative = substr( $path, strlen( $dir ) + 1 );
            $server   = in_array( strtolower( basename( $path ) ), array( '.htaccess', '.user.ini', 'php.ini' ), true );
            if ( ! isset( $files[ $relative ] ) && ( $server || bs_is_php_name( $path, true ) ) ) {
                $results[] = array( 'file' => bs_relative_path( $path ), 'problem' => 'Not part of this plugin' );
            }
        }
    }

    // Folders that match no plugin. WordPress doesn't list these anywhere.
    foreach ( (array) @scandir( WP_PLUGIN_DIR ) as $name ) {
        $path = WP_PLUGIN_DIR . '/' . $name;
        if ( '.' === $name || '..' === $name || isset( $folders[ $name ] ) || ! is_dir( $path ) ) {
            continue;
        }
        if ( is_link( $path ) ) {
            bs_skipped( bs_relative_path( $path ), '(link to another folder)' );
            continue;
        }
        foreach ( bs_list_files( $path ) as $file ) {
            if ( bs_is_php_name( $file, true ) ) {
                $results[] = array( 'file' => bs_relative_path( $file ), 'problem' => 'Not part of any plugin' );
            }
        }
    }

    // Loose files. hello.php and index.php come with WordPress, so skip them if they're unchanged.
    $official = bs_core_checksums();
    foreach ( bs_list_files( WP_PLUGIN_DIR, false ) as $path ) {
        if ( ! bs_is_php_name( $path, true ) || bs_is_silence( $path, $official ) ) {
            continue;
        }
        $problem = 'Not part of any plugin';
        if ( isset( $plugins[ basename( $path ) ] ) ) {
            $problem = 'Single-file plugin, check it by hand';
            foreach ( bs_scan_file( $path ) as $row ) {
                $problem .= '. Suspicious code on line ' . $row['line'] . ': ' . $row['match'];
            }
        }
        $results[] = array( 'file' => bs_relative_path( $path ), 'problem' => $problem );
    }

    if ( $unverified ) {
        echo '<div class="notice notice-warning inline"><p><strong>Could not compare these with WordPress.org:</strong> ' . bs_esc( implode( ', ', $unverified ) ) . '. They only got the suspicious code check, which can miss things. That is normal for paid or custom plugins. For one that is on WordPress.org, try again later, and make sure its version number is real.</p></div>';
    }

    if ( ! $results ) {
        echo $unverified ? '<p>No problems found, but not every plugin could be compared.</p>' : '<p>All plugins match.</p>';
        return;
    }

    echo '<table class="widefat striped">';
    echo '<thead><tr><th>File</th><th>Problem</th><th>Action</th></tr></thead>';
    echo '<tbody>';
    foreach ( $results as $row ) {
        echo '<tr>';
        echo '<td><code>' . bs_esc( $row['file'] ) . '</code></td>';
        echo '<td>' . bs_esc( $row['problem'] ) . '</td>';
        echo '<td>' . bs_row_action( $row, 'plugin' ) . '</td>';
        echo '</tr>';
    }
    echo '</tbody></table>';
}

// A small form with one button. Every action uses this, so each one gets a nonce and a confirm dialog.
function bs_action_button( $action, $fields, $label, $confirm ) {
    $html  = '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"';
    $html .= ' onsubmit="return confirm(' . esc_attr( wp_json_encode( wp_check_invalid_utf8( $confirm, true ) ) ) . ');">';
    $html .= '<input type="hidden" name="action" value="' . esc_attr( $action ) . '">';
    foreach ( $fields as $name => $value ) {
        $html .= '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '">';
    }
    $html .= wp_nonce_field( $action, '_wpnonce', true, false );
    $html .= '<button type="submit" class="button button-small">' . esc_html( $label ) . '</button>';
    $html .= '</form>';
    return $html;
}

function bs_handle_clear_cron() {
    if ( ! bs_can_manage() ) {
        wp_die( 'You are not allowed to do this.' );
    }
    check_admin_referer( 'bs_clear_cron' );

    // Compared with the real list instead of cleaned, because cleaning can change an odd name so it no longer matches.
    $hook  = bs_posted( 'hook' );
    $known = false;
    foreach ( (array) _get_cron_array() as $hooks ) {
        $known = $known || isset( $hooks[ $hook ] );
    }
    if ( ! $known ) {
        bs_redirect_with_notice( 'That scheduled task no longer exists.' );
    }
    $count = wp_unschedule_hook( $hook );

    bs_redirect_with_notice( 'Removed ' . (int) $count . ' scheduled run(s) of ' . $hook . '.' );
}

// File and hook names are URL encoded in the buttons, so names with odd characters arrive unchanged.
function bs_posted( $name ) {
    return isset( $_POST[ $name ] ) && is_string( $_POST[ $name ] ) ? rawurldecode( wp_unslash( $_POST[ $name ] ) ) : '';
}

// Show a one-time message on the scanner page, then send the browser back there.
function bs_redirect_with_notice( $message ) {
    set_transient( 'bs_notice_' . get_current_user_id(), wp_check_invalid_utf8( $message, true ), 60 );
    wp_safe_redirect( admin_url( 'tools.php?page=backdoor-scanner' ) );
    exit;
}

function bs_quarantine_button( $file ) {
    bs_flagged( $file );
    return bs_action_button(
        'bs_quarantine',
        array( 'file' => rawurlencode( $file ) ),
        'Quarantine',
        'Move ' . $file . ' to quarantine? It stops running, and a copy is kept so it can be put back.'
    );
}

// Extra files get Quarantine. Changed or missing official files get Restore.
function bs_row_action( $row, $type ) {
    if ( 0 === strpos( $row['problem'], 'Not part of' ) ) {
        return bs_quarantine_button( $row['file'] );
    }
    if ( in_array( $row['problem'], array( 'Changed', 'Missing' ), true ) ) {
        return bs_action_button(
            'bs_restore',
            array( 'file' => rawurlencode( $row['file'] ), 'type' => $type ),
            'Restore',
            'Replace ' . $row['file'] . ' with the official copy from WordPress.org? The current version is saved in quarantine first.'
        );
    }
    return '';
}

// The quarantine folder's name. The random part stops anyone guessing the address,
// because some servers (nginx) ignore the .htaccess file that blocks access.
function bs_quarantine_folder() {
    $name = get_option( 'bs_quarantine_folder' );
    if ( ! $name ) {
        $name = 'bs-quarantine-' . strtolower( wp_generate_password( 24, false ) );
        update_option( 'bs_quarantine_folder', $name, false );
    }
    return $name;
}

// Makes the quarantine folder if needed and returns a dated .txt path in it.
// .txt so the server can never run it, and the date so nothing gets overwritten.
function bs_quarantine_path( $relative ) {
    $dir = WP_CONTENT_DIR . '/' . bs_quarantine_folder();
    if ( ! is_dir( $dir ) ) {
        wp_mkdir_p( $dir );
        file_put_contents( $dir . '/.htaccess', "Require all denied\n" );
        file_put_contents( $dir . '/index.html', '' ); // Stops servers from listing the folder.
    }
    // File names can't be longer than 255, so keep the end of a long path.
    return $dir . '/' . gmdate( 'Ymd-His' ) . '-' . substr( str_replace( '/', '__', $relative ), -200 ) . '.txt';
}

function bs_handle_quarantine() {
    if ( ! bs_can_manage() ) {
        wp_die( 'You are not allowed to do this.' );
    }
    check_admin_referer( 'bs_quarantine' );

    $relative = bs_posted( 'file' );
    $root     = trailingslashit( realpath( ABSPATH ) );
    $path     = realpath( ABSPATH . $relative );

    // realpath() resolves tricks like ../ so a request can't point outside the WordPress folder.
    if ( ! $path || 0 !== strpos( $path, $root ) || ! is_file( $path ) ) {
        bs_redirect_with_notice( 'Could not find ' . $relative . '.' );
    }
    if ( ! in_array( md5( $relative ), (array) get_transient( 'bs_flagged_' . get_current_user_id() ), true ) ) {
        bs_redirect_with_notice( 'The scan did not flag ' . $relative . '. Scan again and use its button.' );
    }
    if ( 'wp-config.php' === basename( $path ) || realpath( __FILE__ ) === $path ) {
        bs_redirect_with_notice( 'That file is not allowed to be quarantined.' );
    }

    $target = bs_quarantine_path( $relative );

    if ( ! rename( $path, $target ) ) {
        bs_redirect_with_notice( 'Could not move ' . $relative . '. Check file permissions.' );
    }

    $log   = get_option( 'bs_quarantine_log', array() );
    $log[] = array(
        'file'  => $relative,
        'moved' => bs_relative_path( $target ),
        'time'  => time(),
        'user'  => get_current_user_id(),
    );
    update_option( 'bs_quarantine_log', $log, false );

    bs_redirect_with_notice( 'Moved ' . $relative . ' to ' . bs_relative_path( $target ) . '.' );
}

// Where to download a clean core file, and the md5 it must have.
function bs_core_source( $relative ) {
    global $wp_version;

    $checksums = bs_core_checksums();
    if ( ! isset( $checksums[ $relative ] ) || 0 === strpos( $relative, 'wp-content/' ) ) {
        return new WP_Error( 'bs_restore', $relative . ' is not a WordPress core file.' );
    }
    return array(
        'url' => 'https://core.svn.wordpress.org/tags/' . $wp_version . '/' . $relative,
        'md5' => array( $checksums[ $relative ] ),
    );
}

// Same for a plugin file. The slug comes from the folder name, the version from the installed plugin.
function bs_plugin_source( $relative ) {
    require_once ABSPATH . 'wp-admin/includes/plugin.php';

    $prefix = bs_relative_path( WP_PLUGIN_DIR ) . '/';
    if ( 0 !== strpos( $relative, $prefix ) ) {
        return new WP_Error( 'bs_restore', $relative . ' is not in the plugins folder.' );
    }

    // wp-content/plugins/akismet/class.akismet.php becomes akismet and class.akismet.php.
    list( $slug, $file ) = array_pad( explode( '/', substr( $relative, strlen( $prefix ) ), 2 ), 2, '' );

    $version = '';
    foreach ( get_plugins() as $plugin_file => $plugin ) {
        if ( dirname( $plugin_file ) === $slug ) {
            $version = $plugin['Version'];
        }
    }
    if ( ! $version ) {
        return new WP_Error( 'bs_restore', 'Could not find the installed version of ' . $slug . '.' );
    }

    $files = bs_plugin_checksums( $slug, $version, true );
    if ( ! isset( $files[ $file ]['md5'] ) ) {
        return new WP_Error( 'bs_restore', $file . ' is not in the official file list for ' . $slug . ' ' . $version . '.' );
    }

    // Some plugins only publish to trunk. If this tag doesn't exist, the download fails and we refuse.
    return array(
        'url' => 'https://plugins.svn.wordpress.org/' . $slug . '/tags/' . $version . '/' . $file,
        'md5' => (array) $files[ $file ]['md5'],
    );
}

function bs_handle_restore() {
    if ( ! bs_can_manage() ) {
        wp_die( 'You are not allowed to do this.' );
    }
    check_admin_referer( 'bs_restore' );

    $relative = bs_posted( 'file' );
    $type     = bs_posted( 'type' );

    $source = ( 'plugin' === $type ) ? bs_plugin_source( $relative ) : bs_core_source( $relative );
    if ( is_wp_error( $source ) ) {
        bs_redirect_with_notice( $source->get_error_message() );
    }

    // A missing file has no realpath, so check its folder instead. The folder must be inside WordPress.
    $root = trailingslashit( realpath( ABSPATH ) );
    $dir  = realpath( dirname( ABSPATH . $relative ) );
    if ( ! $dir || 0 !== strpos( trailingslashit( $dir ), $root ) ) {
        bs_redirect_with_notice( 'Could not find the folder for ' . $relative . '.' );
    }
    $path = $dir . '/' . basename( $relative );

    // A symlink could point the write somewhere else, so refuse those too.
    if ( 'wp-config.php' === basename( $path ) || is_link( $path )
        || 0 === strpos( trailingslashit( $dir ), trailingslashit( realpath( __DIR__ ) ) ) ) {
        bs_redirect_with_notice( 'That file is not allowed to be restored.' );
    }

    // Only write the download if it matches the official checksum.
    $response = wp_remote_get( $source['url'], array( 'timeout' => 20 ) );
    $body     = wp_remote_retrieve_body( $response );
    if ( 200 !== wp_remote_retrieve_response_code( $response ) || ! in_array( md5( $body ), $source['md5'], true ) ) {
        bs_redirect_with_notice( 'Could not get a copy of ' . $relative . ' that matches the official checksum. Nothing was changed.' );
    }

    // Keep the infected version as evidence.
    $note = '';
    if ( file_exists( $path ) ) {
        if ( ! copy( $path, bs_quarantine_path( $relative ) ) ) {
            bs_redirect_with_notice( 'Could not save a copy of ' . $relative . ' first. Nothing was changed.' );
        }
        $note = ' The old version was saved in ' . bs_relative_path( WP_CONTENT_DIR . '/' . bs_quarantine_folder() ) . '.';
    }

    if ( false === file_put_contents( $path, $body ) ) {
        bs_redirect_with_notice( 'Could not write ' . $relative . '. Check file permissions.' );
    }

    bs_redirect_with_notice( 'Restored ' . $relative . ' from WordPress.org.' . $note );
}

function bs_handle_remove_admin() {
    if ( ! bs_can_manage() || ! current_user_can( 'delete_users' ) ) {
        wp_die( 'You are not allowed to do this.' );
    }
    check_admin_referer( 'bs_remove_admin' );

    $user_id = isset( $_POST['user_id'] ) ? (int) $_POST['user_id'] : 0;
    $user    = get_userdata( $user_id );

    if ( ! $user ) {
        bs_redirect_with_notice( 'Could not find that user.' );
    }
    // Deleting yourself would lock you out.
    if ( get_current_user_id() === $user_id ) {
        bs_redirect_with_notice( 'You cannot remove your own account.' );
    }
    // This button is only for admins. Other users are managed on the normal Users page.
    if ( ! in_array( $user_id, wp_list_pluck( bs_get_admins(), 'ID' ), true ) ) {
        bs_redirect_with_notice( $user->user_login . ' is not an admin.' );
    }

    // wp_delete_user() lives in an admin file that isn't always loaded.
    require_once ABSPATH . 'wp-admin/includes/user.php';

    // The second argument moves their posts to you instead of deleting them.
    if ( ! wp_delete_user( $user_id, get_current_user_id() ) ) {
        bs_redirect_with_notice( 'Could not remove ' . $user->user_login . '.' );
    }

    bs_redirect_with_notice( 'Removed the admin ' . $user->user_login . '. Their posts now belong to you.' );
}

// Does this RewriteRule point back to the same site, with or without www?
function bs_is_own_redirect( $line ) {
    if ( ! preg_match( '/^\s*RewriteRule\s+\S+\s+https?:\/\/([^\/\s]+)/i', $line, $m ) ) {
        return false;
    }
    $host = preg_replace( '/^www\./', '', strtolower( $m[1] ) );
    $own  = preg_replace( '/^www\./', '', strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) );
    return in_array( $host, array( '%{http_host}', '%{server_name}', $own ), true );
}

function bs_render_spam_section() {
    global $wpdb;

    echo '<h2>SEO spam</h2>';

    // 1. Bursts: 20 or more posts, pages or products created in the same hour.
    $bursts = $wpdb->get_results(
        "SELECT SUBSTRING( post_date, 1, 13 ) AS hour, post_type, COUNT(*) AS total
        FROM {$wpdb->posts}
        WHERE post_type IN ( 'post', 'page', 'product' )
        AND post_status <> 'auto-draft'
        GROUP BY hour, post_type
        HAVING COUNT(*) >= 20
        ORDER BY total DESC
        LIMIT 20"
    );

    echo '<h3>Bursts of new content</h3>';
    if ( ! $bursts ) {
        echo '<p>No hour with 20 or more new posts, pages or products.</p>';
    } else {
        echo '<p>Spam is often added in big batches. An import can look like this too, so check what these are.</p>';
        echo '<table class="widefat striped">';
        echo '<thead><tr><th>Hour</th><th>Type</th><th>Created</th></tr></thead>';
        echo '<tbody>';
        foreach ( $bursts as $burst ) {
            echo '<tr>';
            echo '<td>' . esc_html( $burst->hour . ':00' ) . '</td>';
            echo '<td>' . esc_html( $burst->post_type ) . '</td>';
            echo '<td>' . esc_html( $burst->total ) . '</td>';
            echo '</tr>';
        }
        echo '</tbody></table>';
    }


    // 2. Hidden links: a link inside content that uses a style to hide it.
    // [[:space:]]* allows any spacing. Each part is one way to make text disappear.
    $hiding = array(
        'display[[:space:]]*:[[:space:]]*none',
        'visibility[[:space:]]*:[[:space:]]*hidden',
        '(left|right|top|text-indent)[[:space:]]*:[[:space:]]*-[0-9]{4}',
        'left[[:space:]]*:[[:space:]]*-9',
        'text-indent[[:space:]]*:[[:space:]]*-9',
        'font-size[[:space:]]*:[[:space:]]*0(px|em|rem|pt|%)?[[:space:]]*[;"\']',
        'opacity[[:space:]]*:[[:space:]]*0(\.0+)?[[:space:]]*[;"\']',
    );
    $hidden = $wpdb->get_results(
        $wpdb->prepare(
            "SELECT ID, post_title, post_type FROM {$wpdb->posts}
            WHERE post_type IN ( 'post', 'page', 'product' )
            AND post_status <> 'auto-draft'
            AND post_content LIKE %s
            AND post_content REGEXP %s
            LIMIT 50",
            '%<a %',
            implode( '|', $hiding )
        )
    );

    echo '<h3>Hidden links</h3>';
    if ( ! $hidden ) {
        echo '<p>No links hidden with styles in posts, pages or products.</p>';
    } else {
        echo '<p>Links that visitors can\'t see but search engines can. Open each one and look at the code.</p>';
        echo '<table class="widefat striped">';
        echo '<thead><tr><th>Title</th><th>Type</th><th>Action</th></tr></thead>';
        echo '<tbody>';
        foreach ( $hidden as $post ) {
            $title = $post->post_title ? $post->post_title : '(no title)';
            echo '<tr>';
            echo '<td>' . bs_esc( $title ) . '</td>';
            echo '<td>' . esc_html( $post->post_type ) . '</td>';
            echo '<td><a class="button" href="' . esc_url( get_edit_post_link( $post->ID ) ) . '">Edit</a></td>';
            echo '</tr>';
        }
        echo '</tbody></table>';
    }


    // 3. Rewrite rules in .htaccess that hackers use for spam.
    $checks = array(
        '/HTTP_(USER_AGENT|REFERER).*(google|bing|yahoo|yandex|baidu)/i' => 'Treats search engines differently',
        '/^\s*RewriteRule\s+\S+\s+https?:\/\//i'                       => 'Sends visitors to another site',
        '/^\s*RewriteRule\s+\S+\s+\S*(?<!index)\.php/i'                 => 'Sends requests to a PHP file',
        '/auto_(prepend|append)_file/i'                                 => 'Loads a PHP file on every request',
    );
    $htaccess = ABSPATH . '.htaccess';
    $found    = array();
    if ( is_readable( $htaccess ) ) {
        foreach ( file( $htaccess, FILE_IGNORE_NEW_LINES ) as $i => $line ) {
            foreach ( $checks as $pattern => $why ) {
                if ( 'Sends visitors to another site' === $why && bs_is_own_redirect( $line ) ) {
                    continue; // Sending http to https on the same site is normal.
                }
                if ( preg_match( $pattern, $line ) ) {
                    $found[] = array( 'line' => $i + 1, 'text' => $line, 'why' => $why );
                    break;
                }
            }
        }
    }

    echo '<h3>Rewrite rules</h3>';
    if ( ! file_exists( $htaccess ) ) {
        echo '<p>No .htaccess file in the WordPress folder.</p>';
    } elseif ( ! $found ) {
        echo '<p>Nothing odd in .htaccess.</p>';
    } else {
        echo '<p>Lines in .htaccess that are often added by hackers. Remove them by hand after taking a copy of the file.</p>';
        echo '<table class="widefat striped">';
        echo '<thead><tr><th>Line</th><th>Rule</th><th>Why</th></tr></thead>';
        echo '<tbody>';
        foreach ( $found as $row ) {
            echo '<tr>';
            echo '<td>' . esc_html( $row['line'] ) . '</td>';
            echo '<td><code>' . bs_esc( $row['text'] ) . '</code></td>';
            echo '<td>' . esc_html( $row['why'] ) . '</td>';
            echo '</tr>';
        }
        echo '</tbody></table>';
    }
}
