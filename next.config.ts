import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  output: "standalone",
  async rewrites() {
    return [
      {
        source: "/.well-known/jwks.json",
        destination: "/api/.well-known/jwks.json",
      },
    ];
  },
};

export default nextConfig;
