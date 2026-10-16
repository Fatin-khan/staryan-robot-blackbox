import type { Metadata } from "next";
import "./globals.css";
export const metadata: Metadata = {
  title: "Staryan Robot Blackbox",
  description: "Robot security observability and evidence management"
};
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}
