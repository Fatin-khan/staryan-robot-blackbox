import type { Metadata } from "next";
import "./globals.css";
import AppNavigation from "./components/AppNavigation";

export const metadata: Metadata = {
  title: "Staryan Robot Blackbox",
  description: "Robot security observability and evidence management",
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <div className="app-layout">
          <AppNavigation />
          <div className="app-main">{children}</div>
        </div>
      </body>
    </html>
  );
}