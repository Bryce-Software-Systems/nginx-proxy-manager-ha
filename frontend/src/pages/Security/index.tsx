import { HasPermission } from "src/components";
import { ADMIN, VIEW } from "src/modules/Permissions";
import Dashboard from "./Dashboard";

const Security = () => {
	return (
		<HasPermission section={ADMIN} permission={VIEW} pageLoading loadingNoLogo>
			<Dashboard />
		</HasPermission>
	);
};

export default Security;
