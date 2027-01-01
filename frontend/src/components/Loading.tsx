export function Loading({ label }: { label: string }) {
    return (
        <div className="loading" role="status">
            <span className="visually-hidden">{label}</span>
            <div className="skeleton" aria-hidden="true"><i /><i /><i /><i /></div>
        </div>
    );
}
