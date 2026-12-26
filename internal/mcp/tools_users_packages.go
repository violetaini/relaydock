package mcp

import (
	"context"
	"net/http"
	"strconv"

	mcpgo "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// registerUserPackageTools 用户 + 套餐 域(list/get/create/update/delete + 状态/限速/邮箱/备注 + 套餐绑定)。
func registerUserPackageTools(s *server.MCPServer, b *bridge) {
	// —— 用户:只读 ——
	s.AddTool(readTool("user_list", "列出所有用户(状态、套餐、配额等)。"),
		func(ctx context.Context, _ mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			return b.get(ctx, "/api/admin/users")
		})

	s.AddTool(readTool("user_detail", "查询指定用户的订阅/配额信息。",
		mcpgo.WithString("username", mcpgo.Required(), mcpgo.Description("用户名")),
	),
		func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			u, err := req.RequireString("username")
			if err != nil {
				return mcpgo.NewToolResultError("username 必填"), nil
			}
			return b.get(ctx, "/api/admin/users/"+pathEscape(u)+"/management")
		})

	// —— 用户:写 ——
	s.AddTool(writeTool("user_create", "创建新用户。", false,
		mcpgo.WithString("username", mcpgo.Required(), mcpgo.Description("用户名")),
		mcpgo.WithString("password", mcpgo.Required(), mcpgo.Description("密码")),
		mcpgo.WithString("email", mcpgo.Description("邮箱")),
		mcpgo.WithString("nickname", mcpgo.Description("昵称")),
	),
		func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			return b.send(ctx, http.MethodPost, "/api/admin/users/create", argsBody(req))
		})

	s.AddTool(writeTool("user_set_status", "启用/禁用用户。", false,
		mcpgo.WithString("username", mcpgo.Required(), mcpgo.Description("用户名")),
		mcpgo.WithBoolean("is_active", mcpgo.Required(), mcpgo.Description("true 启用 / false 禁用")),
	),
		func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			return b.send(ctx, http.MethodPost, "/api/admin/users/status", argsBody(req))
		})

	s.AddTool(writeTool("user_set_limits", "设置用户设备数覆盖。固定节点限速和流量请使用 user_set_node_limits。", false,
		mcpgo.WithString("username", mcpgo.Required(), mcpgo.Description("用户名")),
		mcpgo.WithNumber("device_limit_override", mcpgo.Description("设备数,0 不限,留空走套餐默认")),
	),
		func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			return b.send(ctx, http.MethodPost, "/api/admin/users/limits", argsBody(req))
		})

	s.AddTool(writeTool("user_set_node_limits", "保存固定节点限速、流量与连接数覆盖。映射键为节点 ID。提交要保留的限速和连接数映射。", false,
		mcpgo.WithString("username", mcpgo.Required(), mcpgo.Description("用户名")),
		mcpgo.WithObject("node_speed_overrides", mcpgo.Required(), mcpgo.Description("节点 ID 到 Mbps；空对象清除")),
		mcpgo.WithObject("node_device_overrides", mcpgo.Required(), mcpgo.Description("节点 ID 到连接数；空对象清除")),
		mcpgo.WithObject("node_traffic_overrides", mcpgo.Description("节点 ID 到 GB；省略时保留现值，空对象清除")),
	), func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		body := argsBody(req)
		for _, field := range []string{"node_speed_overrides", "node_device_overrides"} {
			if _, ok := body[field].(map[string]any); !ok {
				return mcpgo.NewToolResultError(field + " 必须是对象"), nil
			}
		}
		return b.send(ctx, http.MethodPut, "/api/admin/users/node-limits", body)
	})

	s.AddTool(writeTool("user_set_email", "更新用户邮箱(用于通知/标识)。覆盖式更新。", true,
		mcpgo.WithString("username", mcpgo.Required(), mcpgo.Description("用户名")),
		mcpgo.WithString("email", mcpgo.Required(), mcpgo.Description("新邮箱")),
	),
		func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			return b.send(ctx, http.MethodPost, "/api/admin/users/update-email", argsBody(req))
		})

	s.AddTool(writeTool("user_set_remark", "更新用户备注(管理员视角的标签/备注,不影响用户本身)。", true,
		mcpgo.WithString("username", mcpgo.Required(), mcpgo.Description("用户名")),
		mcpgo.WithString("remark", mcpgo.Required(), mcpgo.Description("新备注")),
	),
		func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			return b.send(ctx, http.MethodPost, "/api/admin/users/remark", argsBody(req))
		})

	s.AddTool(writeTool("user_delete", "删除用户(会解绑套餐、清理入站凭据)。", true,
		mcpgo.WithString("username", mcpgo.Required(), mcpgo.Description("用户名")),
		mcpgo.WithBoolean("confirm", mcpgo.Description("必须为 true 才执行")),
	),
		func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			u, err := req.RequireString("username")
			if err != nil {
				return mcpgo.NewToolResultError("username 必填"), nil
			}
			if msg, ok := confirmGate(req, "删除用户 "+u); !ok {
				return msg, nil
			}
			return b.send(ctx, http.MethodPost, "/api/admin/users/delete", map[string]any{"username": u})
		})

	// —— 套餐:只读 ——
	s.AddTool(readTool("package_list", "列出所有套餐(流量/周期/节点/限速/设备数)。"),
		func(ctx context.Context, _ mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			return b.get(ctx, "/api/admin/packages")
		})

	// —— 套餐:写 ——
	s.AddTool(writeTool("package_create", "创建套餐，支持套餐、模块和单项流量额度。", false, packageWriteOptions()...),
		func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			return b.send(ctx, http.MethodPost, "/api/admin/packages/create", argsBody(req))
		})

	s.AddTool(writeTool("package_update", "覆盖式更新套餐。请先读 package_list，将要保留的配置一并提交，并检查 outbound_policy_warning。", true,
		append([]mcpgo.ToolOption{mcpgo.WithNumber("id", mcpgo.Required(), mcpgo.Description("套餐 ID"))}, packageWriteOptions()...)...),
		func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			return b.send(ctx, http.MethodPost, "/api/admin/packages/update", argsBody(req))
		})

	s.AddTool(writeTool("package_delete", "删除套餐(会自动解绑所有该套餐的用户,影响半径较大)。", true,
		mcpgo.WithNumber("id", mcpgo.Required(), mcpgo.Description("套餐 ID")),
		mcpgo.WithBoolean("confirm", mcpgo.Description("必须为 true 才执行")),
	),
		func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			idF, err := req.RequireFloat("id")
			if err != nil {
				return mcpgo.NewToolResultError("id 必填"), nil
			}
			if msg, ok := confirmGate(req, "删除套餐"); !ok {
				return msg, nil
			}
			return b.send(ctx, http.MethodDelete, "/api/admin/packages/"+strconv.FormatInt(int64(idF), 10), nil)
		})

	s.AddTool(writeTool("package_assign", "把用户绑定到套餐。", false,
		mcpgo.WithString("username", mcpgo.Required(), mcpgo.Description("用户名")),
		mcpgo.WithNumber("package_id", mcpgo.Required(), mcpgo.Description("套餐 ID")),
		mcpgo.WithString("start_date", mcpgo.Description("开始日期 YYYY-MM-DD")),
		mcpgo.WithString("expire_date", mcpgo.Description("到期日期 YYYY-MM-DD")),
	),
		func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			return b.send(ctx, http.MethodPost, "/api/admin/packages/assign", argsBody(req))
		})

	s.AddTool(writeTool("package_unassign", "解绑用户的套餐。", false,
		mcpgo.WithString("username", mcpgo.Required(), mcpgo.Description("用户名")),
	),
		func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			return b.send(ctx, http.MethodPost, "/api/admin/packages/unassign", argsBody(req))
		})
}

func packageWriteOptions() []mcpgo.ToolOption {
	return []mcpgo.ToolOption{
		mcpgo.WithString("name", mcpgo.Required(), mcpgo.Description("套餐名")),
		mcpgo.WithString("description", mcpgo.Description("套餐说明")),
		mcpgo.WithNumber("cycle_days", mcpgo.Required(), mcpgo.Min(1), mcpgo.Description("周期天数")),
		mcpgo.WithBoolean("is_reset", mcpgo.Description("是否启用周期重置")),
		mcpgo.WithNumber("reset_day", mcpgo.Description("重置日")),
		mcpgo.WithString("node_traffic_reset_period", mcpgo.Enum("monthly", "quarterly", "yearly")),
		mcpgo.WithString("traffic_mode", mcpgo.Enum("oneway", "twoway")),
		mcpgo.WithString("template_filename", mcpgo.Description("订阅模板文件名")),
		mcpgo.WithNumber("traffic_limit_gb", mcpgo.Min(0), mcpgo.Description("套餐总流量 GB")),
		mcpgo.WithNumber("node_module_traffic_limit_gb", mcpgo.Min(0)),
		mcpgo.WithNumber("server_module_traffic_limit_gb", mcpgo.Min(0)),
		mcpgo.WithNumber("forwarding_module_traffic_limit_gb", mcpgo.Min(0)),
		mcpgo.WithNumber("subscribe_module_traffic_limit_gb", mcpgo.Min(0)),
		mcpgo.WithNumber("device_limit", mcpgo.Min(0), mcpgo.Description("默认设备数")),
		mcpgo.WithArray("nodes", mcpgo.Description("节点 ID 数组")),
		mcpgo.WithArray("subscribe_file_ids", mcpgo.Description("订阅 ID 数组")),
		mcpgo.WithObject("node_multipliers", mcpgo.Description("节点 ID 到流量倍率")),
		mcpgo.WithObject("node_traffic_limits", mcpgo.Description("节点 ID 到 GB")),
		mcpgo.WithObject("node_speed_limits", mcpgo.Description("节点 ID 到 Mbps")),
		mcpgo.WithObject("node_device_limits", mcpgo.Description("节点 ID 到设备数")),
		mcpgo.WithObject("subscribe_multipliers", mcpgo.Description("订阅 ID 到流量倍率")),
		mcpgo.WithObject("subscribe_traffic_limits", mcpgo.Description("订阅 ID 到 GB")),
		mcpgo.WithObject("subscribe_speed_limits", mcpgo.Description("订阅 ID 到 Mbps")),
		mcpgo.WithObject("subscribe_device_limits", mcpgo.Description("订阅 ID 到设备数")),
		mcpgo.WithArray("server_grants", mcpgo.Description("服务器授权对象数组")),
		mcpgo.WithArray("forwarding_grants", mcpgo.Description("转发授权对象数组")),
		mcpgo.WithArray("outbound_policies", mcpgo.Description("出站规则组，含 policy、scope_mode、node_ids 和 server_ids；空数组清除")),
	}
}
