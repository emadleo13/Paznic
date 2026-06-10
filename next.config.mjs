/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // The Anthropic SDK is server-only; keep it external so Next doesn't bundle it.
  // (Next 14 name — renamed to serverExternalPackages in Next 15.)
  experimental: { serverComponentsExternalPackages: ["@anthropic-ai/sdk"] },
};

export default nextConfig;
