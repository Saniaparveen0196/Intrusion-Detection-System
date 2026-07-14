type Props = {
  title: string;
  value: number | string;
  color: string;
};

export default function StatCard({ title, value, color }: Props) {
  return (
    <div className="col-md-3 mb-4">
      <div className={`card text-white bg-${color} shadow`}>
        <div className="card-body text-center">
          <h2>{value}</h2>
          <h5>{title}</h5>
        </div>
      </div>
    </div>
  );
}