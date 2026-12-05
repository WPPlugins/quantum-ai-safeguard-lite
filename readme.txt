=== Quantum AI Safeguard Site Hardening ===
Contributors: quantumaisafeguard
Tags: security, security headers, hardening, xml-rpc, user enumeration
Requires at least: 6.0
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 0.3.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

One-click hardening: security headers, hidden version numbers, XML-RPC off and user enumeration blocked. No external requests unless you add a key.

== Description ==

Quantum AI Safeguard Site Hardening applies a small set of safe, widely recommended security settings as soon as you activate it. It is written for small businesses, clinics and offices that have no security specialist.

"Quantum AI Safeguard" is the name of our business (https://quantum-ai-safeguard.com). The plugin itself does not use AI. It makes no external requests unless you add a connection key for our optional monitoring service (see "External service" below).

What it does:

* Sends basic security headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy` and `Permissions-Policy`.
* Optionally sends HSTS (off by default; turn it on only when the whole site works over HTTPS).
* Hides the WordPress version (generator tag and `?ver=` on core assets) and the `X-Powered-By` header.
* Disables XML-RPC, a common entry point for password guessing.
* Blocks user enumeration by visitors through `?author=` and the REST API users endpoints.
* Optionally publishes `/.well-known/security.txt` (RFC 9116) with your contact URL.
* Optionally shows the status of our website monitoring service and a daily external scan summary on the settings page, if you use that service and add a connection key.

Settings are under **Settings > Quantum AI Safeguard**. Each item can be turned on or off.

This plugin does not replace updates. Keep WordPress, themes, plugins and PHP up to date.

To see how your site looks from the outside after activating the plugin, you can run our free check at https://quantum-ai-safeguard.com/check (no sign-up). The settings page links to it; the plugin itself sends nothing.

= External service =

This plugin can connect to the Quantum AI Safeguard website monitoring service. This is optional and off by default. Nothing is sent until a site administrator pastes a connection key into **Settings > Quantum AI Safeguard**.

* What the service provides: the monitoring status of this site (up or down, last check, 7-day uptime, certificate expiry) and a summary of a daily external scan of public information (score, grade and up to five items worth fixing). The connection key can only read the results for this one site.
* When the plugin connects: only when an administrator opens the settings page (results are cached for one hour) or clicks "Refresh now". There are no background or scheduled requests.
* What is sent: the connection key (in the Authorization header), this site's home URL and the plugin version. No visitor data, user data or content is sent.
* Where it is sent: `https://zgrgomcurdyctkdtatci.supabase.co/functions/v1/site-status` (operated by Quantum AI Safeguard on Supabase).
* Monitoring requires an account (a 30-day free trial is available); the plugin itself is free and fully functional without it.
* Terms of service: https://quantum-ai-safeguard.com/legal/terms
* Privacy policy: https://quantum-ai-safeguard.com/legal/privacy

To stop all requests, click "Disconnect" on the settings page or delete the plugin.

= Privacy =

Without a connection key, the plugin makes no external HTTP requests. It sets no cookies and collects no data about your visitors. It stores its own settings, and the connection key if you add one, in the `wp_options` table.

= 日本語 =

有効化するだけで、基本のセキュリティ設定（セキュリティヘッダー、バージョン表示の非表示、XML-RPC の停止、ユーザー名の列挙対策、security.txt）を整えます。データの収集は行いません。量子AIセーフガードの自動監視をお使いの方は、マイページで発行した連携キーを貼ると、監視状況と毎日の外部スキャンの要約を設定画面で確認できます。キーを設定しない限り、外部とは通信しません。

== Installation ==

1. In your admin screen, go to **Plugins > Add New**, search for "Quantum AI Safeguard Site Hardening", then install and activate it. Or upload the zip file from **Plugins > Add New > Upload Plugin**.
2. The recommended settings are applied on activation.
3. To change them, open **Settings > Quantum AI Safeguard**.

== Frequently Asked Questions ==

= Will it break my site? =

The defaults avoid settings that commonly break sites. HSTS is off by default. If you post from a mobile app or a tool that uses XML-RPC, turn "Disable XML-RPC" off.

= Does the plugin send any data to you? =

Not unless you add a connection key for our monitoring service. Without a key, the plugin makes no external requests. With a key, it sends only the key, your site's home URL and the plugin version when you open the settings page. See "External service".

= How do I get a connection key? =

Sign up for website monitoring at https://quantum-ai-safeguard.com (a 30-day free trial is available), confirm that you own the site, then issue a "WordPress connection key" for the site on My page. The key is shown only once.

= What is the "monitoring verification string"? =

It is optional and only for people who signed up for the separate website monitoring service by Quantum AI Safeguard (https://quantum-ai-safeguard.com). If you paste the string you received, the plugin shows it at `/.well-known/qas-verification.txt` and in a meta tag so the service can confirm that you own the site. The plugin itself sends nothing. Leave it empty if you do not use the service. Privacy policy: https://quantum-ai-safeguard.com/legal/privacy

= Does it work with page caching or a CDN? =

Headers are sent by WordPress, so cached pages served by a CDN may need the same headers configured there.

== Changelog ==

= 0.3.0 =
* Optional connection to the Quantum AI Safeguard website monitoring service: paste a connection key to see the monitoring status and a daily external scan summary on the settings page. Without a key, nothing changes and no requests are made.
* Readme: added the "External service" section.

= 0.2.2 =
* Settings page: added a link to the free external check and updated the services link. No change to how the plugin works.

= 0.2.1 =
* Renamed to Quantum AI Safeguard Site Hardening.
* Translations are now provided through translate.wordpress.org instead of bundled files.

= 0.2.0 =
* Prepared for the WordPress.org plugin directory: translation-ready strings, unique prefixes, input sanitization and a Settings link on the Plugins screen.
* Settings saved by 0.1.x are migrated automatically.

= 0.1.0 =
* First release.

== Upgrade Notice ==

= 0.3.0 =
Adds an optional connection to our monitoring service. Nothing is sent unless you add a connection key. Settings are kept.

= 0.2.2 =
Adds a link to a free external check on the settings page. Settings are kept.

= 0.2.1 =
Settings are kept. The plugin has a new display name; nothing else changes for you.
