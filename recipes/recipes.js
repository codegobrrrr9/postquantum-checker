// Fix recipes, one per stack (AGENTS.md rule 7): every entry has sources and the date they were read. verified:false means no source for the
// specific steps was found, and the page says so. Summaries of what a source says are paraphrases, never copied text.
// Read 2026-12-05 through search summaries and the linked pages; re-check before relying on a date or a product name.

const CHECKED = '2026-12-05';
const src = (title, url) => ({ title, url, checked: CHECKED });

export const RECIPES = {
  cloudflare: {
    title: 'Cloudflare',
    verified: true,
    summary: 'Cloudflare negotiates the hybrid group for visitors automatically when TLS 1.3 is on. There is no separate post-quantum switch.',
    steps: [
      'Make sure TLS 1.3 is enabled for the zone. That is the only visitor-side requirement; the client must also support X25519MLKEM768.',
      'For the leg from Cloudflare to your origin: automatic key exchange is on for all zones, and Cloudflare prefers the hybrid when your origin supports it. Your origin needs OpenSSL 3.5+ or Go 1.24+ (see the nginx and Caddy recipes).',
    ],
    sources: [src('Cloudflare: Is your domain using post-quantum encryption?', 'https://blog.cloudflare.com/post-quantum-visibility/'), src('Cloudflare changelog: automatic origin key exchange (2026-07-21)', 'https://developers.cloudflare.com/changelog/post/2026-07-21-automatic-origin-key-exchange/')],
  },
  vercel: {
    title: 'Vercel',
    verified: true,
    summary: 'Vercel has had X25519MLKEM768 on by default for inbound connections since 7 November 2025. There is nothing to configure.',
    steps: [
      'Nothing to change for visitors. If this check could not negotiate the hybrid group, re-run it; if it still cannot, tell Vercel support what you saw.',
      'For connections your code makes to other services: Vercel says every supported Node.js version supports X25519MLKEM768 and that it is updating the Python runtime. Whether a connection is post-quantum also depends on the service you call.',
    ],
    sources: [src('Vercel: response to the NSA guidance on post-quantum cryptography', 'https://vercel.com/blog/vercels-response-to-the-nsa-guidance-on-post-quantum-cryptography'), src('Vercel changelog: post-quantum crypto', 'https://vercel.com/changelog/post-quantum-crypto')],
  },
  'aws-cloudfront': {
    title: 'Amazon CloudFront',
    verified: true,
    summary: 'CloudFront supports the hybrid key exchange on all existing TLS security policies, on by default, at no extra charge.',
    steps: [
      'Nothing to enable for visitors. A TLS 1.3-only policy named TLS1.3_2025 also exists; choosing it drops clients that do not speak TLS 1.3, so check your audience first.',
      'The leg from CloudFront to your origin is separate: check what your origin (load balancer or server) supports.',
    ],
    sources: [src('AWS: CloudFront hybrid post-quantum key establishment (Sept 2025)', 'https://aws.amazon.com/about-aws/whats-new/2025/09/amazon-cloudfront-TLS-policy-post-quantum-support')],
  },
  'aws-alb': {
    title: 'AWS Application Load Balancer',
    verified: true,
    summary: 'On ALB and NLB the hybrid key exchange is opt-in: you move the listener to a post-quantum TLS security policy.',
    steps: [
      'Update each HTTPS listener to one of the PQ-TLS security policies (console or API). The exact policy names are in the ALB user guide table of security policies; they were not confirmed here, so copy them from the AWS documentation.',
      'Afterwards watch the ALB connection logs, which show whether a connection used classical or post-quantum key exchange.',
    ],
    sources: [src('AWS: Application and Network Load Balancers support post-quantum key exchange (Nov 2025)', 'https://aws.amazon.com/about-aws/whats-new/2025/11/network-load-balancers-post-quantum-key-exchange-tls')],
  },
  nginx: {
    title: 'nginx',
    verified: true,
    summary: 'nginx built against OpenSSL 3.5 or newer already offers X25519MLKEM768 when you leave ssl_ecdh_curve unset. An older hardening list switches it off.',
    steps: [
      'Check the OpenSSL version nginx is linked against (`nginx -V` shows it). You need 3.5 or newer.',
      'Remove any `ssl_ecdh_curve` line copied from older hardening guides (for example `X25519:secp384r1:prime256v1`); an explicit list replaces the default and leaves the hybrid out.',
      'Or set it explicitly: `ssl_ecdh_curve X25519MLKEM768:X25519;` (nginx\'s own quickstart form). On OpenSSL older than 3.5 nginx refuses to start with this line.',
      'Reload nginx and run this check again. You can also log `$ssl_curve` or test with `openssl s_client -groups X25519MLKEM768`.',
    ],
    sources: [src('NGINX: Post-Quantum Cryptography support in NGINX', 'https://blog.nginx.org/blog/pqc-nginx'), src('00f.net: how to enable post-quantum key exchange in nginx', 'https://00f.net/2025/03/27/post-quantum-nginx/')],
  },
  caddy: {
    title: 'Caddy',
    verified: true,
    summary: 'Caddy 2.10.0 and newer, built with Go 1.24 or newer, offers X25519MLKEM768 by default.',
    steps: [
      'Upgrade to Caddy 2.10.0 or newer, built with Go 1.24 or newer. You do not need to configure the group.',
      'A community report describes a Go 1.24 build that still negotiated plain X25519, so run this check after upgrading instead of assuming.',
    ],
    sources: [src('Caddy community: Post Quantum Caddy', 'https://caddy.community/t/post-quantum-caddy/30260'), src('Caddy pull request 6542: X25519MLKEM768 support', 'https://github.com/caddyserver/caddy/pull/6542'), src('Cloudflare docs: post-quantum support by software', 'https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/')],
  },
  apache: {
    title: 'Apache httpd',
    verified: false,
    summary: 'Apache uses OpenSSL\'s group list. With OpenSSL 3.5 or newer the default list already starts with X25519MLKEM768, so the usual fix is to upgrade OpenSSL and remove a restrictive group line.',
    steps: [
      'Upgrade the OpenSSL that Apache uses to 3.5 or newer.',
      'Look for an `SSLOpenSSLConfCmd` line that restricts curves or groups and leaves X25519MLKEM768 out; one vendor guide warns that such a line disables post-quantum key exchange. Remove it or add the hybrid group.',
      'Run this check again. The exact Apache directive syntax was not confirmed against Apache\'s own documentation, so treat these steps as a starting point.',
    ],
    sources: [src('OpenSSL SSL_CONF_cmd: default group list in 3.5 (mirror)', 'https://manpages.debian.org/trixie/libssl-doc/SSL_CONF_cmd.3ssl.en.html'), src('Apache mod_ssl documentation', 'https://httpd.apache.org/docs/mod/mod_ssl.html')],
  },
  fastly: {
    title: 'Fastly',
    verified: true,
    summary: 'Fastly began offering the hybrid key exchange to visitors in April 2025 and has an origin-side setting per delivery service.',
    steps: [
      'For visitors there is normally nothing to enable. If this check did not negotiate it, ask Fastly support.',
      'For the connection from Fastly to your origin, turn on the post-quantum option for that delivery service; Fastly describes it as an offer, with classical key exchange still available. Fastly\'s posts differ on dates, so read the current documentation.',
    ],
    sources: [src('Fastly: post-quantum key exchange to origins', 'https://www.fastly.com/blog/post-quantum-key-exchange-origins/'), src('Fastly: future-proofing TLS against quantum threats', 'https://www.fastly.com/blog/future-proofing-tls-encryption-against-quantum-threats')],
  },
  akamai: {
    title: 'Akamai',
    verified: true,
    summary: 'Akamai reports end-to-end post-quantum key exchange generally available on its Enhanced TLS network since 12 August 2026; the origin leg is opt-in.',
    steps: [
      'Ask your Akamai account team or check the property settings for the post-quantum option; the origin leg is described as opt-in.',
      'Run this check again after the change.',
    ],
    sources: [src('Akamai: future-proofing the internet, end-to-end PQC (Aug 2026)', 'https://www.akamai.com/blog/security/2026/aug/future-proofing-internet-akamai-achieves-end-to-end-pqc')],
  },
  netlify: {
    title: 'Netlify',
    verified: false,
    summary: 'No announcement of post-quantum key exchange was found for Netlify. TLS is terminated by Netlify, so you cannot change it yourself.',
    steps: [
      'Ask Netlify support, or check their changelog, whether X25519MLKEM768 is supported.',
      'If it is not and you need it, putting a CDN that supports it in front is an option with its own trade-offs.',
    ],
    sources: [],
  },
  'github-pages': {
    title: 'GitHub Pages',
    verified: false,
    summary: 'No announcement of post-quantum key exchange was found for GitHub Pages. GitHub terminates TLS, so you cannot change it yourself.',
    steps: [
      'There is no setting for this. If you need it, a CDN that supports X25519MLKEM768 in front of a custom domain is an option with its own trade-offs.',
    ],
    sources: [],
  },
  generic: {
    title: 'Your stack',
    verified: true,
    summary: 'The fix is in whatever terminates TLS for your domain: a CDN, a load balancer or a web server.',
    steps: [
      'Find what terminates TLS. If it is a CDN or load balancer, look in its documentation for post-quantum or ML-KEM; the stack-specific recipes on this page cover the common ones.',
      'If you run the server yourself, a TLS library of OpenSSL 3.5 or newer, or Go 1.24 or newer, offers X25519MLKEM768 by default. Avoid hardening lists that name groups without it.',
      'Run this check again after the change.',
    ],
    sources: [src('NGINX: Post-Quantum Cryptography support in NGINX', 'https://blog.nginx.org/blog/pqc-nginx'), src('Cloudflare docs: post-quantum support by software', 'https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/')],
  },
};

export function recipeFor(stack) {
  const r = RECIPES[stack] || RECIPES.generic;
  return { stack: RECIPES[stack] ? stack : 'generic', ...r };
}
