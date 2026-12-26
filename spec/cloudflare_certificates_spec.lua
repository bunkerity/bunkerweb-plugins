-- luacheck: std min+busted
describe("Cloudflare origin certificates across reloads", function()
	local function instance(multisite)
		local shared, worker, disk, sni = {}, {}, true, "app"
		local service =
			{ SERVER_NAME = "app www.example.com", USE_CLOUDFLARE = "yes", CLOUDFLARE_MANAGE_ORIGIN_CERTS = "yes" }
		local function identity(value)
			return value
		end
		local modules = {
			["cloudflare.cloudflare_helpers"] = require("cloudflare/cloudflare_helpers"),
			["bunkerweb.plugin"] = {},
			["resty.ipmatcher"] = {},
			["ngx.ssl"] = {
				parse_pem_cert = identity,
				parse_pem_priv_key = identity,
				server_name = function()
					return sni
				end,
			},
			["bunkerweb.utils"] = {
				get_variable = function()
					return multisite and "yes" or "no"
				end,
				get_multiple_variables = function()
					return multisite and { app = service } or { global = service }
				end,
				has_variable = function()
					return multisite or service.USE_CLOUDFLARE == "yes"
				end,
				read_files = function(paths)
					if paths[1]:match("trusted_ips.conf$") then
						return true, { "" }
					elseif disk and paths[1]:match("/app/origin_cert.pem$") then
						return true, { "cert", "key" }
					end
					return false, "absent"
				end,
			},
			cjson = { encode = identity, decode = identity },
			middleclass = function()
				return {}
			end,
		}
		local env = setmetatable({
			ngx = { req = {}, var = {}, md5 = identity },
			require = function(name)
				return modules[name]
			end,
		}, { __index = _G })
		local plugin = assert(loadfile("cloudflare/cloudflare.lua", "t", env))()
		plugin.logger = { log = function() end }
		plugin.datastore = {
			set = function()
				return true
			end,
		}
		plugin.internalstore = {
			set = function(_, key, value, _, local_worker)
				local store = local_worker and worker or shared
				store[key] = value
				return true
			end,
			get = function(_, key, local_worker)
				return (local_worker and worker or shared)[key], "not found"
			end,
			delete = function(_, key)
				shared[key] = nil
				return true
			end,
		}
		function plugin.ret(_, ok, message, value)
			assert.is_true(ok, message)
			return value
		end
		local function reload(files, name)
			worker, disk, sni = {}, files, name or "app"
			plugin:init()
			return plugin:ssl_certificate()
		end
		return service, reload
	end

	for _, multisite in ipairs({ true, false }) do
		for _, setting in ipairs({ "USE_CLOUDFLARE", "CLOUDFLARE_MANAGE_ORIGIN_CERTS" }) do
			it("forgets the backup on " .. setting .. "=no with multisite " .. tostring(multisite), function()
				local service, reload = instance(multisite)
				assert.same({ "cert", "key" }, reload(true))
				assert.same({ "cert", "key" }, reload(false, "www.example.com"))
				service[setting] = "no"
				assert.is_nil(reload(false))
				service[setting] = "yes"
				assert.is_nil(reload(false))
			end)
		end
	end

	it("does not extend the backup to a newly added name", function()
		local service, reload = instance(false)
		assert.same({ "cert", "key" }, reload(true))
		service.SERVER_NAME = "app new.example.com"
		assert.is_nil(reload(false, "new.example.com"))
		assert.same({ "cert", "key" }, reload(false))
	end)
end)
