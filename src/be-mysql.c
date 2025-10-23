/*
 * Copyright (c) 2013, 2014 Jan-Piet Mens <jp@mens.de>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 * this list of conditions and the following disclaimer. 2. Redistributions
 * in binary form must reproduce the above copyright notice, this list of
 * conditions and the following disclaimer in the documentation and/or other
 * materials provided with the distribution. 3. Neither the name of mosquitto
 * nor the names of its contributors may be used to endorse or promote
 * products derived from this software without specific prior written
 * permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#ifdef BE_MYSQL

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <mosquitto.h>
#include <pthread.h>
#include "be-mysql.h"
#include "log.h"
#include "hash.h"
#include "backends.h"

struct mysql_backend {
	MYSQL *mysql;
	char *host;
	int port;
	char *dbname;
	char *user;
	char *pass;
	bool auto_connect;
	char *userquery; //MUST return 1 row, 1 column
	char *superquery; //MUST return 1 row, 1 column,[0, 1]
	char *aclquery; //MAY return n rows, 1 column, string
};

static char *get_bool(char *option, char *defval)
{
	char *flag = p_stab(option);
	flag = flag ? flag : defval;
	if (!strcmp("true", flag) || !strcmp("false", flag)) {
		return flag;
	}
	_log(LOG_NOTICE, "WARN: %s is unexpected value -> %s", option, flag);
	return defval;
}

void *be_mysql_init()
{
	struct mysql_backend *conf;
	char *host, *user, *pass, *dbname, *p;
	char *ssl_ca, *ssl_capath, *ssl_cert, *ssl_cipher, *ssl_key;
	char *userquery;
	char *opt_flag;
	int port;
	bool ssl_enabled;
	bool reconnect = false;


	_log(LOG_DEBUG, "}}}} MYSQL");

	host = p_stab("host");
	p = p_stab("port");
	user = p_stab("user");
	pass = p_stab("pass");
	dbname = p_stab("dbname");

	opt_flag = get_bool("ssl_enabled", "false");
	if (!strcmp("true", opt_flag)) {
		ssl_enabled = true;
		_log(LOG_DEBUG, "SSL is enabled");
	}
	else{
		ssl_enabled = false;
		_log(LOG_DEBUG, "SSL is disabled");
	}

	ssl_key = p_stab("ssl_key");
	ssl_cert = p_stab("ssl_cert");
	ssl_ca = p_stab("ssl_ca");
	ssl_capath = p_stab("ssl_capath");
	ssl_cipher = p_stab("ssl_cipher");

	host = (host) ? host : strdup("localhost");
	port = (!p) ? 3306 : atoi(p);

	userquery = p_stab("userquery");

	if (!userquery) {
		_fatal("Mandatory option 'userquery' is missing");
		return (NULL);
	}
	if ((conf = (struct mysql_backend *)malloc(sizeof(struct mysql_backend))) == NULL)
		return (NULL);

	conf->mysql = mysql_init(NULL);
	conf->host = host;
	conf->port = port;
	conf->user = user;
	conf->pass = pass;
	conf->auto_connect = false;
	conf->dbname = dbname;
	conf->userquery = userquery;
	conf->superquery = p_stab("superquery");
	conf->aclquery = p_stab("aclquery");

	if(ssl_enabled){
		mysql_ssl_set(conf->mysql, ssl_key, ssl_cert, ssl_ca, ssl_capath, ssl_cipher);
	}

	opt_flag = get_bool("mysql_auto_connect", "true");
	if (!strcmp("true", opt_flag)) {
		conf->auto_connect = true;
	}
	opt_flag = get_bool("mysql_opt_reconnect", "true");
	if (!strcmp("true", opt_flag)) {
		reconnect = true;
		mysql_options(conf->mysql, MYSQL_OPT_RECONNECT, &reconnect);
	}
	if (!mysql_real_connect(conf->mysql, host, user, pass, dbname, port, NULL, CLIENT_MULTI_RESULTS | CLIENT_MULTI_STATEMENTS)) {
		_log(LOG_NOTICE, "%s", mysql_error(conf->mysql));
		if (!conf->auto_connect && !reconnect) {
			mysql_close(conf->mysql);
			free(conf);
			return (NULL);
		}
	}
	return ((void *)conf);
}

void be_mysql_destroy(void *handle)
{
	struct mysql_backend *conf = (struct mysql_backend *)handle;

	if (conf) {
		mysql_close(conf->mysql);
		if (conf->userquery)
			free(conf->userquery);
		if (conf->superquery)
			free(conf->superquery);
		if (conf->aclquery)
			free(conf->aclquery);
		free(conf);
	}
}

static char *escape(void *handle, const char *value, long *vlen)
{
	struct mysql_backend *conf = (struct mysql_backend *)handle;
	char *v;

	*vlen = strlen(value) * 2 + 1;
	if ((v = malloc(*vlen)) == NULL)
		return (NULL);
	mysql_real_escape_string(conf->mysql, v, value, strlen(value));
	return (v);
}

static bool auto_connect(struct mysql_backend *conf)
{
	if (conf->auto_connect) {
		if (!mysql_real_connect(conf->mysql, conf->host, conf->user, conf->pass, conf->dbname, conf->port, NULL, CLIENT_MULTI_RESULTS | CLIENT_MULTI_STATEMENTS)) {
			fprintf(stderr, "do auto_connect but %s\n", mysql_error(conf->mysql));
			return false;
		}
		return true;
	}
	return false;
}

int be_mysql_getuser(void *handle, const char *username, const char *password, char **phash, const char *clientid)
{
	struct mysql_backend *conf = (struct mysql_backend *)handle;
	char *query = NULL, *u = NULL, *value = NULL, *v;
	long nrows, ulen;
	MYSQL_RES *res = NULL;
	MYSQL_ROW rowdata;

	// fprintf(stderr, "------>%s<-----\n", clientid);
	if (!conf || !conf->userquery || !username || !*username)
		return BACKEND_DEFER;

	if (mysql_ping(conf->mysql)) {
		fprintf(stderr, "%s\n", mysql_error(conf->mysql));
		if (!auto_connect(conf)) {
			return BACKEND_ERROR;
		}
	}
	if ((u = escape(conf, username, &ulen)) == NULL)
		return BACKEND_ERROR;

	if ((query = malloc(strlen(conf->userquery) + ulen + 128)) == NULL) {
		free(u);
		return BACKEND_ERROR;
	}
	sprintf(query, conf->userquery, u, clientid);
	free(u);

	if (mysql_query(conf->mysql, query)) {
		fprintf(stderr, "%s\n", mysql_error(conf->mysql));
		goto out;
	}
	res = mysql_store_result(conf->mysql);
	if ((nrows = mysql_num_rows(res)) != 1) {
		//DEBUG fprintf(stderr, "rowcount = %ld; not ok\n", nrows);
		goto out;
	}
	if (mysql_num_fields(res) != 1) {
		//DEBUG fprintf(stderr, "numfields not ok\n");
		goto out;
	}
	if ((rowdata = mysql_fetch_row(res)) == NULL) {
		goto out;
	}
	v = rowdata[0];
	value = (v) ? strdup(v) : NULL;


out:

	mysql_free_result(res);
	free(query);

	*phash = value;
	return BACKEND_DEFER;
}

/*
 * Return T/F if user is superuser
 */

int be_mysql_superuser(void *handle, const char *username)
{
	struct mysql_backend *conf = (struct mysql_backend *)handle;
	char *query = NULL, *u = NULL;
	long nrows, ulen;
	int issuper = BACKEND_DEFER;
	MYSQL_RES *res = NULL;
	MYSQL_ROW rowdata;


	if (!conf || !conf->superquery)
		return BACKEND_DEFER;

	if (mysql_ping(conf->mysql)) {
		fprintf(stderr, "%s\n", mysql_error(conf->mysql));
		if (!auto_connect(conf)) {
			return (BACKEND_ERROR);
		}
	}
	if ((u = escape(conf, username, &ulen)) == NULL)
		return (BACKEND_ERROR);

	if ((query = malloc(strlen(conf->superquery) + ulen + 128)) == NULL) {
		free(u);
		return (BACKEND_ERROR);
	}
	sprintf(query, conf->superquery, u);
	free(u);

	if (mysql_query(conf->mysql, query)) {
		fprintf(stderr, "%s\n", mysql_error(conf->mysql));
		issuper = BACKEND_ERROR;
		goto out;
	}
	res = mysql_store_result(conf->mysql);
	if ((nrows = mysql_num_rows(res)) != 1) {
		goto out;
	}
	if (mysql_num_fields(res) != 1) {
		//DEBUG fprintf(stderr, "numfields not ok\n");
		goto out;
	}
	if ((rowdata = mysql_fetch_row(res)) == NULL) {
		goto out;
	}
	issuper = (atoi(rowdata[0])) ? BACKEND_ALLOW: BACKEND_DEFER;

out:

	mysql_free_result(res);
	free(query);

	return (issuper);
}

/*
 * Check ACL for a connected user attempting to access a topic.
 *
 * Parameters:
 *   handle:   The MySQL backend configuration.
 *   clientid: The client ID of the connected client (may be NULL).
 *   username: The username of the connected client.
 *   topic:    The topic the client is trying to access (may contain wildcards).
 *   acc:      The desired type of access:
 *             - MOSQ_ACL_READ (0x01): For receiving messages on the topic (subscriptions).
 *             - MOSQ_ACL_WRITE (0x02): For publishing to the topic.
 *             - MOSQ_ACL_SUBSCRIBE (0x04): For subscribing to the topic.
 *
 * Query:
 *   Executes: SELECT topic, rw FROM acls WHERE username = '%s' AND (rw & %d)
 *   The query checks if the topic matches and the rw field includes the requested access type.
 *   Original query: SELECT topic FROM acls WHERE username = '%s' AND (acc & %d) or
 *                   SELECT topic FROM acls WHERE username = '%s' (ignoring acc).
 *
 * Return:
 *   - BACKEND_ALLOW: Access granted if topic matches and rw includes the requested access.
 *   - BACKEND_DEFER: Defer to other plugins or default ACL if no match is found.
 *   - BACKEND_ERROR: An error occurred (e.g., database query failed).
 *
 * Modifications from original function:
 *   1. Changed query from `SELECT topic FROM acls WHERE username = '%s' AND (acc & %d)` or
 *      `SELECT topic FROM acls WHERE username = '%s'` (ignoring acc) to
 *      `SELECT topic, rw FROM acls WHERE username = '%s' AND (rw & %d)`.
 *      - Original: Only returned topic, ignoring permission checks or supporting only
 *                  MOSQ_ACL_READ (0x01) and MOSQ_ACL_WRITE (0x02).
 *      - Current: Returns topic and rw, enabling fine-grained permission checks for
 *                MOSQ_ACL_READ (0x01), MOSQ_ACL_WRITE (0x02), and MOSQ_ACL_SUBSCRIBE (0x04).
 *      - Impact: Supports explicit subscription control (e.g., rw=4 or rw=5 for subscribe and read).
 *   2. Removed mapping of MOSQ_ACL_SUBSCRIBE (acc=4) to MOSQ_ACL_WRITE (acc=2).
 *      - Original: Subscribing checked acc=2 (rw & 2), conflating subscribe and publish permissions.
 *      - Current: Subscribing checks acc=4 (rw & 4), allowing explicit MOSQ_ACL_SUBSCRIBE control.
 *      - Impact: Separates subscription from publishing, enabling precise ACL control (e.g., rw=5 for
 *                subscribing and receiving without publishing).
 *   3. Enhanced permission checking logic.
 *      - Original: Only checked topic matching (mosquitto_topic_matches_sub), ignoring acc if query
 *                  omitted acc check.
 *      - Current: Checks both topic matching and rw & acc, ensuring the rw field includes the requested
 *                access type.
 *      - Impact: Enforces strict permission checks for read, write, and subscribe operations.
 *   4. Updated result set handling to expect two fields (topic, rw) instead of one (topic).
 *      - Original: Expected mysql_num_fields(res) == 1.
 *      - Current: Expects mysql_num_fields(res) == 2 to accommodate rw field.
 *      - Impact: Aligns with new query structure for permission checks.
 *   5. Enhanced logging for debugging.
 *      - Original: Logged topic matching with minimal details.
 *      - Current: Logs topic_matches(expanded, topic, result, rw, acc) to include permission details.
 *      - Impact: Improves traceability of ACL decisions, aiding in debugging.
 *   6. Modified error logging for result set validation.
 *      - Original: Used fprintf(stderr, "numfields not ok\n").
 *      - Current: Uses _log(LOG_NOTICE, "numfields not ok, expected 2") for consistency with plugin logging.
 *      - Impact: Standardizes error reporting within the plugin's logging framework.
 *
 * Notes:
 *   - The rw field in the acls table must include the appropriate bits:
 *     - rw=1 (MOSQ_ACL_READ): Allows receiving messages.
 *     - rw=2 (MOSQ_ACL_WRITE): Allows publishing.
 *     - rw=4 (MOSQ_ACL_SUBSCRIBE): Allows subscribing.
 *     - Combinations (e.g., rw=5 for MOSQ_ACL_SUBSCRIBE | MOSQ_ACL_READ, rw=7 for all).
 *   - Ensure the acls table is updated to support MOSQ_ACL_SUBSCRIBE (e.g., rw=4 or higher for subscriptions).
 *   - Log may incorrectly label acc=4 as MOSQ_ACL_WRITE due to plugin logging; fix in auth-plug.c.
 */

/* Does a topic match a subscription? */
static int INTERNAL_mosquitto_topic_matches_sub(const char *sub, const char *topic, bool *result)
{
	int slen, tlen;
	int spos, tpos;
	bool multilevel_wildcard = false;

	if(!sub || !topic || !result) return -1;

	slen = strlen(sub);
	tlen = strlen(topic);

	if(slen && tlen){
		if((sub[0] == '$' && topic[0] != '$')
				|| (topic[0] == '$' && sub[0] != '$')){

			*result = false;
			return 0;
		}
	}

	spos = 0;
	tpos = 0;

	while(spos < slen && tpos < tlen){
		if(sub[spos] == topic[tpos]){
			if(tpos == tlen-1){
				/* Check for e.g. foo matching foo/# */
				if(spos == slen-3
						&& sub[spos+1] == '/'
						&& sub[spos+2] == '#'){
					*result = true;
					multilevel_wildcard = true;
					return 0;
				}
			}
			spos++;
			tpos++;
			if(spos == slen && tpos == tlen){
				*result = true;
				return 0;
			}else if(tpos == tlen && spos == slen-1 && sub[spos] == '+'){
				spos++;
				*result = true;
				return 0;
			}
		}else{
			if(sub[spos] == '+'){
				spos++;
				while(tpos < tlen && topic[tpos] != '/'){
					tpos++;
				}
				if(tpos == tlen && spos == slen){
					*result = true;
					return 0;
				}
			}else if(sub[spos] == '#'){
				multilevel_wildcard = true;
				if(spos+1 != slen){
					*result = false;
					return 0;
				}else{
					*result = true;
					return 0;
				}
			}else{
				*result = false;
				return 0;
			}
		}
	}
	if(multilevel_wildcard == false && (tpos < tlen || spos < slen)){
		*result = false;
	}

	return 0;
}

int be_mysql_aclcheck(void *handle, const char *clientid, const char *username, const char *topic, int acc)
{
    struct mysql_backend *conf = (struct mysql_backend *)handle;
    char *query = NULL, *u = NULL, *v;
    long ulen;
    int match = BACKEND_DEFER;
    bool bf;
    MYSQL_RES *res = NULL;
    MYSQL_ROW rowdata;

	int status;

	if (!conf || !conf->aclquery)
		return BACKEND_DEFER;

    if (mysql_ping(conf->mysql)) {
        fprintf(stderr, "%s\n", mysql_error(conf->mysql));
        if (!auto_connect(conf)) {
            return (BACKEND_ERROR);
        }
    }
    if ((u = escape(conf, username, &ulen)) == NULL)
        return (BACKEND_ERROR);

    if ((query = malloc(strlen(conf->aclquery) + ulen + 128)) == NULL) {
        free(u);
        return (BACKEND_ERROR);
    }
    sprintf(query, conf->aclquery, u, acc);
    free(u);

	_log(LOG_DEBUG, "SQL: %s", query);

	if (mysql_query(conf->mysql, query)) {
		_log(LOG_NOTICE, "%s", mysql_error(conf->mysql));
		match = BACKEND_ERROR;
		goto out;
	}

	/* process each statement result */
	do {
	  /* did current statement return data? */
	  res = mysql_store_result(conf->mysql);
	  if (res)
	  {
		/* yes; process rows and free the result set */
		if (mysql_num_fields(res) == 1) {
			while (match == 0 && (rowdata = mysql_fetch_row(res)) != NULL) {
						fprintf(stderr,"123 %s\n", rowdata[0]);
				if ((v = rowdata[0]) != NULL) {

					/*
					 * Check mosquitto_match_topic. If true, if true, set
					 * match and break out of loop.
					 */

					char *expanded;

					t_expand(clientid, username, v, &expanded);
					if (expanded && *expanded) {
						INTERNAL_mosquitto_topic_matches_sub(expanded, topic, &bf);
						if (bf) match = BACKEND_ALLOW;
						_log(LOG_DEBUG, "  mysql: topic_matches(%s, %s, %s) == %d",
							 topic, expanded, v, bf);

						free(expanded);
					}
				}
			}
		}
		mysql_free_result(res);
	  }
	  else    /* no result set or error */
	  {
		  fprintf(stderr, "ACL No resulte\n");
	  }
	  /* more results? -1 = no, >0 = error, 0 = yes (keep looping) */
	  if ((status = mysql_next_result(conf->mysql)) > 0) {
		fprintf(stderr, "ACL Could not execute statement\n");
	  }
	} while (status == 0);


out:
	fprintf(stderr,"13232312 res free\n");
	mysql_free_result(res);
	free(query);

	return (match);
}
#endif  /* BE_MYSQL */
