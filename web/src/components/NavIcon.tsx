export type NavIconName = "home" | "pull-requests" | "rules" | "people" | "status" | "activity";

const PATHS: Record<NavIconName, string> = {
  home: "M4 11l8-7 8 7v9h-5v-6H9v6H4z",
  "pull-requests":
    "M6 3.8a2.2 2.2 0 1 1 0 4.4 2.2 2.2 0 0 1 0-4.4zM6 15.8a2.2 2.2 0 1 1 0 4.4 2.2 2.2 0 0 1 0-4.4zM18 15.8a2.2 2.2 0 1 1 0 4.4 2.2 2.2 0 0 1 0-4.4zM6 8.2v7.6M18 15.8V10a4 4 0 0 0-4-4h-3",
  rules: "M5 4h14v16H5zM9 9h6M9 13h6",
  people:
    "M9 4.8a3.2 3.2 0 1 1 0 6.4 3.2 3.2 0 0 1 0-6.4zM3 20c0-4 2.5-6 6-6s6 2 6 6M16 5.3a3 3 0 0 1 0 5.5M17.5 14.5c2.3.7 3.5 2.6 3.5 5.5",
  status: "M12 3l8 3v6c0 5-3.4 7.8-8 9-4.6-1.2-8-4-8-9V6z",
  activity: "M5 6h14M5 12h14M5 18h9",
};

/** Decoration beside a menu item's name; CSS shows it only in the wide rail. */
export function NavIcon({ name }: { name: NavIconName }) {
  return (
    <svg className="nav-icon" viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" focusable="false">
      <path d={PATHS[name]} />
    </svg>
  );
}
