import { useState } from "react";
import { Mark } from "@/components/checkpoint/Mark";

const REPO = "https://github.com/spongebob2005/BOOMSTACK";

const LINKS = [
  { href: "index.html#how", label: "How it works" },
  { href: "index.html#gate", label: "Install gate" },
  { href: "index.html#exit-codes", label: "Exit codes" },
  { href: "report.html", label: "Report viewer", page: "report" },
  { href: "dashboard-demo.html", label: "Dashboard", page: "dashboard" },
] as const;

export function Header({ current }: { current: "home" | "report" | "dashboard" }) {
  const [open, setOpen] = useState(false);
  return (
    <header className="relative z-20 mx-auto flex max-w-304 items-center gap-6 px-6 py-5 md:px-10">
      <a href="index.html" className="flex min-h-11 items-center gap-3 rounded text-chalk" aria-current={current === "home" ? "page" : undefined}>
        <Mark className="size-8" />
        <span translate="no" className="text-lg font-bold tracking-tight font-stretch-85%">BOOM STACK</span>
      </a>
      <nav aria-label="Site" className="ml-auto">
        <button
          type="button"
          className="min-h-11 rounded-full border border-border px-4 text-sm lg:hidden"
          aria-expanded={open}
          aria-controls="site-links"
          onClick={() => setOpen((v) => !v)}
        >
          Menu
        </button>
        <ul
          id="site-links"
          className={`${open ? "flex" : "hidden"} absolute inset-x-4 top-full flex-col gap-1 rounded-lg border border-border bg-card p-2 lg:static lg:flex lg:flex-row lg:items-center lg:gap-7 lg:border-0 lg:bg-transparent lg:p-0`}
        >
          {LINKS.map((link) => (
            <li key={link.href}>
              <a
                href={link.href}
                aria-current={"page" in link && link.page === current ? "page" : undefined}
                className="block rounded px-3 py-3 text-[0.95rem] text-fog transition-colors duration-150 hover:text-chalk aria-[current=page]:text-chalk lg:px-0 lg:py-0.5"
                onClick={() => setOpen(false)}
              >
                {link.label}
              </a>
            </li>
          ))}
          <li>
            <a href={REPO} className="mt-1 block rounded-full border border-steel-light px-4 py-3 text-center text-sm text-chalk transition-colors duration-150 hover:border-chalk lg:mt-0 lg:py-1.5">
              GitHub
            </a>
          </li>
        </ul>
      </nav>
    </header>
  );
}
