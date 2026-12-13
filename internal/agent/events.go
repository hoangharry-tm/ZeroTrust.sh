package agent

import (
	adkagent "google.golang.org/adk/v2/agent"
	"google.golang.org/adk/v2/model"
	"google.golang.org/adk/v2/plugin"
	"google.golang.org/adk/v2/tool"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/core"
)

// attackStage is the Stage every agent-layer event carries.
const attackStage = string(core.StageAttack)

// emit publishes ev to sink, recovering any panic so an observer can never
// crash the attack. The pipeline passes its run Emitter, which never blocks.
func emit(sink core.EventSink, ev core.Event) {
	if sink == nil {
		return
	}
	defer func() { _ = recover() }()
	sink.Emit(ev)
}

// eventsPlugin builds the observe-only ADK plugin that publishes tool and
// budget events. It is registered after the budget plugin, so its
// after-model hook runs once the budget has accounted the response and
// budget_tick carries the settled total. Every callback returns (nil, nil):
// it never replaces a request, response, argument or result and never
// short-circuits a call, so registering it changes nothing the agent does.
func eventsPlugin(sink core.EventSink, b *budget) (*plugin.Plugin, error) {
	return plugin.New(plugin.Config{
		Name: "zerotrust-events",
		AfterModelCallback: func(ctx adkagent.Context, _ *model.LLMResponse, _ error) (*model.LLMResponse, error) {
			u := b.snapshot()
			emit(sink, core.Event{
				Kind:  core.EventBudgetTick,
				Stage: attackStage,
				Agent: agentName(ctx),
				Usage: &core.Usage{
					PromptTokens: u.PromptTokens,
					OutputTokens: u.OutputTokens,
					LLMCalls:     int64(u.LLMCalls),
					USD:          u.USD,
					BudgetUSD:    b.maxUSD,
				},
			})
			return nil, nil
		},
		BeforeToolCallback: func(ctx adkagent.Context, t tool.Tool, args map[string]any) (map[string]any, error) {
			method, route := requestTarget(args)
			emit(sink, core.Event{Kind: core.EventToolCalled, Stage: attackStage, Agent: agentName(ctx), Tool: toolName(t), Method: method, Route: route})
			return nil, nil
		},
		AfterToolCallback: func(ctx adkagent.Context, t tool.Tool, args, result map[string]any, err error) (map[string]any, error) {
			method, route := requestTarget(args)
			ev := core.Event{Kind: core.EventToolReturned, Stage: attackStage, Agent: agentName(ctx), Tool: toolName(t), Method: method, Route: route, HTTPStatus: httpStatus(result)}
			if err != nil {
				ev.Detail = err.Error()
			}
			emit(sink, ev)
			return nil, nil
		},
	})
}

func agentName(ctx adkagent.Context) string {
	if ctx == nil {
		return ""
	}
	return ctx.AgentName()
}

func toolName(t tool.Tool) string {
	if t == nil {
		return ""
	}
	return t.Name()
}

// requestTarget reads the HTTP method and URL an http_request call names. It
// only reads the arguments (the agent's own, untrusted); it never edits them.
func requestTarget(args map[string]any) (method, route string) {
	method, _ = args["method"].(string)
	route, _ = args["url"].(string)
	return method, route
}

// httpStatus reads the status an http_request result carries, if any.
func httpStatus(result map[string]any) int {
	switch v := result["status"].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	default:
		return 0
	}
}
