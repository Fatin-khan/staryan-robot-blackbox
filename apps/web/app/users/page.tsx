import { redirect } from "next/navigation";
import { requireAuthenticatedUser } from "../../lib/auth";
import UserManagementClient from "./UserManagementClient";

export default async function UsersPage() {
  const user = await requireAuthenticatedUser();

  if (user.role.toLowerCase() !== "admin") {
    redirect("/");
  }

  return <UserManagementClient currentUserId={user.user_id} />;
}