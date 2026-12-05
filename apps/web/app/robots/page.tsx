import { requireAuthenticatedUser } from "../../lib/auth";
import RobotFleetClient from "./RobotFleetClient";

export default async function RobotsPage() {
  const user = await requireAuthenticatedUser();
  return <RobotFleetClient role={user.role} />;
}