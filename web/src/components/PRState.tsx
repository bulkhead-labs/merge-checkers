import type { BannerTone, StateBanner } from "../lib/decisionbox";
import { TEST_IDS } from "../testids";
import { Words } from "./Words";

const ICONS: Record<BannerTone, string> = {
  held: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M9.5 8.5v7M14.5 8.5v7",
  denied: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M9 9l6 6M15 9l-6 6",
  good: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M8 12.3l2.7 2.7L16 9.5",
  released: "M8 10.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9M11.2 11.8L20 3M16.5 6.5l3 3",
  neutral: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 7.5V12l3 2",
  bad: "M12 4l9 16H3zM12 10v4.5M12 17.3v.1",
};

/** What has become of the pull request, over the whole width of the page. */
export function PRState({ banners }: { banners: StateBanner[] }) {
  return (
    <div className="pr-states" data-testid={TEST_IDS.prSummary}>
      {banners.map(({ tone, title, text }, index) => (
        <div className={`pr-state pr-state-${tone}`} data-tone={tone} key={index}>
          <svg viewBox="0 0 24 24" width="26" height="26" aria-hidden="true" focusable="false">
            <path d={ICONS[tone]} />
          </svg>
          <div className="pr-state-words">
            <h3>
              <Words text={title} />
            </h3>
            {text.map((sentence, line) => (
              <p key={line}>
                <Words text={sentence} />
              </p>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}
