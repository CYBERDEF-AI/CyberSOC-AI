export function Logo({ size = 24 }: { size?: number }) {
    return (
        <svg aria-hidden="true" width={size} height={size} viewBox="0 0 28 28">
            <path d="M5 14L14 5L23 14L14 23Z M5 14H23 M14 5V14" fill="none" stroke="currentColor" strokeWidth="1.8" />
            <circle cx="14" cy="14" r="3.5" fill="currentColor" />
        </svg>
    );
}
