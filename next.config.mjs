/** @type {import('next').NextConfig} */

/**
 * Security headers — the same ones Paznic's own `headers` check grades customer
 * sites on. Selling a security scanner from a site that fails its own check is
 * not a look we can afford, and it makes the demo argument ("here's our score")
 * available during customer conversations.
 *
 * CSP notes: Next.js injects inline hydration scripts, and this app styles via
 * React `style` props (inline style attributes), so both script-src and
 * style-src need 'unsafe-inline'. That is still a real policy — it blocks
 * script loads from any other origin, which is the main XSS delivery route.
 */
const csp = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "connect-src 'self' https://*.supabase.co",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "object-src 'none'",
].join("; ");

const securityHeaders = [
  {
    key: "Strict-Transport-Security",
    value: "max-age=31536000; includeSubDomains",
  },
  { key: "Content-Security-Policy", value: csp },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  {
    key: "Permissions-Policy",
    value: "camera=(), microphone=(), geolocation=(), interest-cohort=()",
  },
];

const nextConfig = {
  reactStrictMode: true,
  // The Anthropic SDK is server-only; keep it external so Next doesn't bundle it.
  // (Next 14 name — renamed to serverExternalPackages in Next 15.)
  experimental: { serverComponentsExternalPackages: ["@anthropic-ai/sdk"] },

  poweredByHeader: false, // don't advertise the framework version

  async headers() {
    return [{ source: "/:path*", headers: securityHeaders }];
  },

  async redirects() {
    return [
      {
        // One canonical origin: paznic.eu. Two live hostnames split SEO and
        // look sloppy to a customer who was sent one link and lands on another.
        //
        // /api is deliberately NOT redirected: Supabase pg_cron calls the
        // sentinel route with net.http_get, which does not follow redirects —
        // redirecting it would silently stop every scheduled scan. The cron
        // jobs move to paznic.eu separately (supabase/cron.sql), and this can
        // be widened to /:path* once they do.
        source: "/:path((?!api/).*)",
        has: [{ type: "host", value: "paznic.vercel.app" }],
        destination: "https://paznic.eu/:path",
        permanent: true,
      },
    ];
  },
};

export default nextConfig;
