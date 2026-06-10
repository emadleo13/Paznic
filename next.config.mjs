/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // The Anthropic SDK is server-only; keep it external so Next doesn't bundle it.
  serverExternalPackages: ["@anthropic-ai/sdk"],
};

export default nextConfig;
