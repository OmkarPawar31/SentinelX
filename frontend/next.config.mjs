/** @type {import('next').NextConfig} */
const nextConfig = {
  output: "standalone",
  // Pin the workspace root to this app so stray parent lockfiles can't confuse
  // standalone output tracing (seen as a warning during local builds).
  outputFileTracingRoot: process.cwd(),
};
export default nextConfig;
