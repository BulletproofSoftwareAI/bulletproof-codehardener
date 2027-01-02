import type { Metadata } from 'next';
import { Inter } from 'next/font/google';
import './globals.css';
import { Providers } from '@/components/Providers';
import { DashboardLayout } from '@/components/DashboardLayout';
import { configuredApiUrl } from '@/lib/api-url';

// Rendered per request, not at build time: the API address below comes from the
// environment of the running server.
export const dynamic = 'force-dynamic';

const inter = Inter({
  subsets: ['latin'],
  display: 'swap',
  variable: '--font-inter',
});

export const metadata: Metadata = {
  title: 'Dashboard | Code Hardener',
  description: 'Security assurance dashboard for AI-first developers',
  icons: {
    icon: '/favicon.ico',
  },
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html
      lang="en"
      className={inter.variable}
      data-api-url={configuredApiUrl()}
      suppressHydrationWarning
    >
      <body className="font-sans bg-bg-primary text-text-primary min-h-screen">
        <Providers>
          <DashboardLayout>
            {children}
          </DashboardLayout>
        </Providers>
      </body>
    </html>
  );
}
