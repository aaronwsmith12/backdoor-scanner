# Backdoor Scanner

A small WordPress plugin that checks a site for common backdoors attackers leave behind after a hack. It adds a page under **Tools > Backdoor Scanner**.

**[Try the infected demo site](https://playground.wordpress.net/?blueprint-url=https://raw.githubusercontent.com/aaronwsmith12/backdoor-scanner/main/demo/blueprint.json)**

The demo runs in your browser with WordPress Playground. Nothing is installed on a server. The planted code is harmless. Each payload decodes to `return;`.

## What it checks

- **Admin users.** Everyone who can control the site, including custom roles. Accounts that code is hiding from the Users page are marked.
- **Scheduled tasks.** Every cron job, plus the function and file it runs.
- **Suspicious code.** Lines in uploads, themes, must-use plugins, `wp-config.php` and the rest of `wp-content` that use functions attackers rely on, like `eval` and `base64_decode`. Any PHP file in uploads is flagged, since that folder should only hold media. So are `.htaccess` and `.user.ini` lines that make other files run as PHP. Every must-use plugin is listed, even if its code looks fine.
- **Core files.** Compares `wp-admin`, `wp-includes` and the root files with the official WordPress.org checksums. Flags files that were changed, are missing or shouldn't be there, plus extra folders next to them that hold PHP.
- **Plugins.** Compares each plugin with its official file list on WordPress.org and flags changed, missing or extra files. Plugins that can't be compared get the suspicious code check and are named in a warning. Files in the plugins folder that don't belong to any plugin are listed too.
- **Not checked.** Folders the scanner couldn't read or that are links to somewhere else, so they don't look clean by mistake.
- **SEO spam.** Hours where 20 or more posts, pages or products were created at once, links in content hidden with styles like `display:none`, `font-size:0` or `left:-9999px`, and `.htaccess` lines that show search engines different pages, send visitors to another site or load a PHP file on every request.

## What it can fix

Each finding has a button next to it. Every button asks you to confirm first, and only admins can use them. On multisite, only network admins can.

- **Remove admin.** Deletes a rogue admin and gives their posts to you. You can't remove your own account.
- **Remove cron job.** Deletes every scheduled run of that hook.
- **Quarantine.** Moves an extra file into a `bs-quarantine` folder in `wp-content` as a `.txt` file so it can't run. The folder name ends in random letters so nobody can guess its address. Nothing is deleted, so you can look at it later.
- **Restore.** Downloads the official copy of a changed or missing core or plugin file from WordPress.org. It only writes the file if it matches the official checksum, and it saves the old version to quarantine first.

Theme files don't have official checksums, so those still say "Reinstall the theme".

## What the demo site finds, and how to fix it

The demo plants nine things that are common on real hacked sites. Several of them work together, which is also common.

### 1. Rogue admin user
`wp_sysadmin` was added days after the real admin. Attackers add an admin so they can get back in after the malware is removed.

**Fix:** Delete the user and give their content to a real admin. Then reset every admin password and change the salts in `wp-config.php` so all sessions are logged out.

### 2. Changed core file
`wp-includes/default-filters.php` has one extra line at the end that loads another file. WordPress runs it on every page.

**Fix:** Don't edit core files by hand. Replace `wp-admin` and `wp-includes` with a clean copy of the same version, then confirm it:

```
wp core download --version=7.1.5 --skip-content --force
wp core verify-checksums
```

### 3. Extra file in wp-includes
`wp-includes/class-wp-cache-helper.php` has a core-sounding name but isn't part of WordPress.

**Fix:** `wp core download --force` overwrites core files but doesn't delete extra ones. Delete the `wp-admin` and `wp-includes` folders before downloading a fresh copy, or remove each file that `wp core verify-checksums` reports as "should not exist".

### 4. Malicious cron job
`wp_maintenance_check` runs every hour, and its code lives in the fake core file. Even if someone cleans the theme, this can put the infection back.

**Fix:** Remove the code first, then delete the event:

```
wp cron event delete wp_maintenance_check
```

### 5. Code hidden in the theme
`eval( base64_decode( ... ) )` was added to the end of the theme's `functions.php`. The base64 hides what the code does from a quick look.

**Fix:** Reinstall the theme from WordPress.org. For a custom theme, compare it with your Git repo or a backup from before the hack.

### 6. PHP file in uploads
`wp-content/uploads/2026/11/thumb.php` is named like an image thumbnail. Attackers often upload a file like this through a vulnerable form or plugin, then load it in the browser.

**Fix:** Delete it and block PHP from running in uploads. On Apache, add a `.htaccess` file in `wp-content/uploads`:

```
<Files *.php>
    Require all denied
</Files>
```

### 7. Hidden must-use plugin
`wp-content/mu-plugins/health-check-loader.php` runs on every page load. Must-use plugins don't show on the Plugins screen and can't be turned off there, which is why attackers like them.

**Fix:** Delete the file. Check every other file in `mu-plugins` too, since most sites have none or only ones their host added.

### 8. Changed plugin file
One line was added to `wp-content/plugins/akismet/class.akismet.php`. The plugin looks normal in wp-admin, but the file no longer matches WordPress.org.

**Fix:** Reinstall the plugin from WordPress.org, then confirm it:

```
wp plugin verify-checksums --all
```

### 9. SEO spam
24 "replica watches" posts were added within one hour. A link pushed 9999px off-screen was added to the "Hello world!" post. `.htaccess` got two lines that send Google and Bing to a spam site, while normal visitors still see the real one. That trick is called cloaking, and it's why owners often don't notice until their search results look wrong.

**Fix:** Delete the spam posts in bulk from Posts. Open "Hello world!" with the Edit button, switch to the code editor and remove the hidden `<div>`. Take a copy of `.htaccess`, then delete the two lines the scanner lists. On a real site, also check Google Search Console for the spam URLs and ask Google to recrawl the cleaned pages.

### Cleaning up the demo with the buttons

Order matters. Remove the code that loads or reschedules things before removing what it loads.

1. **Restore** `wp-includes/default-filters.php` and the Akismet file. This removes the line that loads the fake core file.
2. **Quarantine** `class-wp-cache-helper.php`, `thumb.php` and `health-check-loader.php`.
3. **Remove** the `wp_sysadmin` admin.
4. **Remove** the `wp_maintenance_check` cron job last. Real malware often schedules its job again if its code is still there.

The buttons don't fix the theme's `functions.php` or the SEO spam. On a real site you'd reinstall the theme, and the spam is cleaned up by hand as in section 9.

### After the cleanup
- Find how they got in. Outdated plugins and reused passwords are the usual causes. Check the server access logs around the dates the bad files appeared.
- Change the hosting, SFTP and database passwords too, not just WordPress.
- Scan again a day later to make sure nothing came back.

## Hardening checklist

- [ ] Keep WordPress, plugins and themes updated. Delete any you don't use.
- [ ] Use a strong, unique password and two-factor login for every admin.
- [ ] Keep the number of admin accounts small.
- [ ] Add `define( 'DISALLOW_FILE_EDIT', true );` to `wp-config.php` so code can't be edited from the dashboard.
- [ ] Block PHP in the uploads folder.
- [ ] Set file permissions to 644 for files and 755 for folders. Lock down `wp-config.php` to 600 or 640.
- [ ] Limit login attempts.
- [ ] Keep daily offsite backups and test that a restore works.
- [ ] Run `wp core verify-checksums` and `wp plugin verify-checksums --all` on a schedule.

## Limits

The scanner runs inside the site it checks, so malware that is already running can interfere with it. A clean result is a good sign, not proof. Compare with `wp core verify-checksums` or a scan from your host. It also can't verify its own main file.

The suspicious code check looks for known tricks. New ones can get past it, and some normal plugins use the same functions.

The SEO spam check only looks at posts, pages and products, and at the `.htaccess` file in the WordPress folder. Spam can also hide in other post types, in database options or in the server's own config. A burst of new posts can be a normal import, so look before deleting anything.

The buttons fix what the scanner can prove. Restore only works for core files and plugins from WordPress.org, and only when the plugin's version is tagged there. Quarantine and Remove don't find anything new, so a clean scan after using them doesn't mean the site is clean. Take a backup before using any of them on a live site.

## Run it locally

With the infected demo:

```
npx @wp-playground/cli@latest server --blueprint=./demo/blueprint.json
```

With your local copy of the plugin:

```
npx @wp-playground/cli@latest server --mount=.:/wordpress/wp-content/plugins/backdoor-scanner --mount=./demo/uploads:/wordpress/wp-content/uploads
```