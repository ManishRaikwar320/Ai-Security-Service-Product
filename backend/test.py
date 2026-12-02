from  dynamic_scan.tools.auth_endp_discovery.auth_discovery import run_discovery

result = run_discovery(
    target="https://itinero.company",

    # Login-required page
    auth_check_url="https://itinero.company",

    account_file="account.json",
    session_file="session_state.json",
    report_dir="reports",

    max_pages=150,
    crawl_depth=3,

    use_katana=True,
    use_gau=True
)


print("Total endpoints:",
      result["final_report"]["total_unique_endpoints"])

print("Authenticated endpoints:",
      len(result["authenticated_endpoints"]))

print("Final report:",
      result["final_report_path"])

for endpoint in result["final_report"]["endpoints"]:
    print(endpoint["method"], endpoint["url"])